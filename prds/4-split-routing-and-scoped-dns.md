# PRD #4: Split Routing and Scoped DNS

- **Issue:** [#4](https://github.com/vtmocanu/zeo-vpn-bar/issues/4)
- **Umbrella:** [#6](https://github.com/vtmocanu/zeo-vpn-bar/issues/6) (networking for connected profiles)
- **Priority:** High
- **Status:** In progress. Current state and what is missing: "Where to pick up". M1a is closed (2026-12-31), its offline half not proven. State of 2026-12-02: measurements 2-6 are recorded on macOS build `26B131`, measurement 1 online and measurement 7 for its tunnel-first fixture; measurement 8 is recorded under External facts from Run A (2026-12-01: the empty-string match domain served unrelated names, the entry without match domains did not); the offline half of 1 never ran. Measurements 9-17 (resolver confinement, the loopback reject guard, TCP faults, guard neighbour cost, changed-server replacement and the readiness boundary) are recorded in `docs/network-measurement-spike.md`; their consequences are in the decision log. **DNS protected** and **New lookups protected** stay off: the narrower label has results (a) and (c) on one host and lacks result (b) for `dscacheutil` after route withdrawal. The approved route-only slice is merged into this branch and passed live checks on 2026-11-20 and 2026-11-27 (one profile, IPv4, connect, disconnect and helper-crash recovery); it publishes no DNS. The route-slice lane (Run C) passed again on 2026-12-02 at `daa2ece`, including the live shared-protection re-point case `network-protection-repoint`. M3 has an offline, unwired resolver lifecycle (`ceb7abf`, 2026-12-02); M3 stays open and publisher activation stays held. See "Where to pick up" and "Open questions". The gate runs on Xcode 27.2 with `--build-system native` until #7 is fixed.
- **Depends on:** PRD #1 M2, M4, M5 and M6 (complete); PRD #3 network metadata capture (complete). The signed and live daemon lanes inherit PRD #1's blocked status.
- **Hands off to:** PRD #5 (optional full-tunnel routing and VPN-wide DNS), which extends the policy, planner and applier defined here. M1a's measurement spike also settles PRD #5's resolver mechanism.

## Summary

Make a connected profile usable. The privileged helper turns the network metadata an engine already captures (PRD #3) plus the profile's network policy into an owned set of split routes, protection host routes and one domain-scoped resolver entry. It applies them, keeps them correct across reconnects and network changes, and removes them on disconnect, failure, helper restart or crash. Several profiles work at once. The default route, local networks, the system's own resolvers and every name outside a profile's domains keep using the normal system and LAN paths. Nothing global is rewritten.

## Problem

After PRD #3 a profile authenticates and brings its tunnel interface up with a host address, but routes, DNS servers and domains are shown as "Received, not applied". The tunnel cannot reach anything.

Users today fill that gap outside the app: a local DNS forwarder with per-domain blocks, plus scripts that rewrite resolver settings and repair stale state. That setup exists because vendor clients write high-priority resolver keys and gateway routes and leave them behind after an unclean teardown, a roam or sleep. The failure modes this PRD must not reproduce:

1. A dead tunnel's resolver stays the machine's only resolver, so nothing resolves, including the VPN's own gateway, and the VPN cannot reconnect.
2. While a tunnel is up but its resolver is unreachable, an internal name is answered by public DNS with a cached "no such host", and callers stop retrying.
3. A health check removes resolver or route state mid-connect (during a second-factor prompt), leaving the tunnel up but useless.
4. A gateway host route stays pinned to an interface that no longer has an address after a roam, and the next connect fails with "can't assign requested address".
5. Global DNS, `/etc/resolv.conf` and per-service DNS of physical interfaces are rewritten to work around the above, and must be restored by hand.

## Outcome

Each connected profile applies, by default, exactly what its server pushed, within safety rules: split include routes through its own tunnel interface, and a resolver entry that answers only the pushed domains through the pushed servers. The profile's network policy can add or exclude prefixes, add domains, override servers and set search domains. Everything the helper adds is owned, reconciled and removed.

Disconnected behaviour is deliberate: after a user disconnect or engine exit, the profile's domains resolve through the normal system resolver like any other name. Failure mode 2 is prevented while the resolver entry is installed (connected, including engine transport reconnects), not after disconnect.

Acceptance examples (documentation prefixes and `.test` domains):

1. **Two profiles.** Profile A pushes `198.51.100.0/24`, server `198.51.100.53`, domain `a.test`. Profile B pushes `203.0.113.0/24`, server `203.0.113.53`, domains `b.test` and `lab.b.test`. With both connected: `scutil --dns` shows supplemental resolvers for each profile's domains pointing at its own server; `netstat -rn` shows each prefix on its own interface; `www.example.org` resolves through the system resolver and reaches the internet through the original default route. Disconnecting A removes exactly A's routes and resolver entries; B is unaffected.
2. **Crash.** With A connected, the helper is killed. On restart, before accepting requests, A's resolver entry and protection routes are gone and A's tunnel routes have gone with its interface; the helper-marked entries in `netstat -rn` and `scutil --dns` match the baseline before A connected.
3. **Conflict and takeover.** A is connected with `198.51.100.0/24` and `a.test`. B connects and also pushes them. B connects, its other routes and domains apply, and its details list the range as "used by Profile A" and say that another VPN had the name. When A disconnects, B takes the range over within one reconcile and its details update. B gets the name when it connects again after that (decision of 2026-12-31).
4. **Local network wins.** The Mac is on `192.0.2.0/24`, which stands here for a private network of ordinary size: only such a network takes a range (decision of 2026-12-31). A profile pushes `192.0.2.0/24` and `192.0.0.0/16`. The `/24` is skipped as "overlaps a local network"; the `/16` is installed, and the LAN stays reachable because the connected route is more specific (measurement 7b, on the fixture: a covering pushed prefix left the LAN's own range on the LAN in both orders).
5. **System resolver protected.** The system resolver is `192.0.2.1` on the LAN and an off-link provider resolver `203.0.113.53`; a profile pushes `203.0.113.0/24`. The prefix is installed and an owned host route keeps `203.0.113.53` on the physical path, so unrelated names keep resolving.
6. **Tunnel resolver silent.** The tunnel's server stops answering. Names in the profile's domains fail with a timeout or server failure, never with a public "no such host"; unrelated names keep resolving; the profile warns that the VPN's DNS servers do not answer after the grace period. Nothing is removed until the user disconnects or the engine exits. The rescue of a frozen VPN (decision of 2026-12-30) removes nothing itself: it retries with the session it has. If it gives up, it ends the attempt, and the normal teardown removes what the attempt owns.

## Out of scope

- Full-tunnel routing and VPN-wide DNS (PRD #5). Here a default or broad route is skipped and reported, never installed.
- A local DNS forwarder or any resolver process; rewriting global DNS, `/etc/resolv.conf`, the primary service or physical interfaces' DNS.
- Keeping a profile's domains away from public DNS while it is disconnected.
- DNS rules unrelated to a VPN profile (home or LAN domain forwarding, hosts-file overrides).
- Repairing state written by other VPN clients; removing any route or resolver key the helper cannot prove it created.
- Kill switch, captive portal handling, per-application routing, proxy settings.
- Re-applying a changed MTU on reconnect, and changing the existing `ipChangedOnReconnect` refusal.
- Applying a policy edit to a connected profile (takes effect on the next connect).
- OpenVPN pushed-option mapping (the OpenVPN engine PRD maps its options onto the same metadata and policy contract).

## Decisions fixed by this PRD

| Decision | Choice |
|---|---|
| Authority | The helper computes, applies and reconciles the plan. The app sends policy with `engine.start` and reads results through `engine.status`; no separate apply operation |
| Compatibility | `engine.start` requires operation protocol v3; the app refuses to start an engine against a v2 helper, so a policy is never silently dropped |
| Default policy | Pushed include routes and pushed domains (split domains plus the default domain) through pushed servers; the app omits `SearchDomains` and adds no pushed search list (in measurement 3's tested configuration macOS still searched the match domain) |
| Policy location | The engine-neutral `networkPolicyExtension` slot, with its own extension schema version. The profile schema stays 1: an older app already refuses a non-null extension (`ProfilesCodec`), and never rewrites the primary file |
| Tunnel routes | Unscoped interface routes: gateway is the tunnel's link-level address, flags `RTF_UP`, `RTF_STATIC`, `RTF_PROTO1`; no `RTF_GATEWAY`, no `RTF_IFSCOPE`; installed only after host addresses |
| Tunnel route ownership | Not journaled: they are removed with the interface when the helper and runner release its descriptors (measured by M1a measurement 6: `routePurged` after normal detach and after helper kill, IPv4 and IPv6, host and network routes). Live ownership is held in memory |
| Protection host routes | Owned host routes on the physical path for every live gateway and every system resolver covered by any installed route; journaled; shared by reference count across leases; re-pointed with `RTM_CHANGE`. The next hop (gateway, interface, scope, on-link flag) comes from the **underlying route**: the longest-prefix match in a bounded kernel route dump after removing every helper-owned route (tunnel, protection and, in PRD #5, half-default, reject and physical-exclude routes) and every route on a helper tunnel interface, so a stale protection route is never its own source. An existing foreign host route for the destination is reused without ownership or mutation. With no usable underlying route, the covering route is skipped (`unprotectable`) instead of installed |
| System resolver limit | The planner considers the first 8 system resolvers from `State:/Network/Global/DNS`; any route that would cover a system resolver beyond the 8th, or one that cannot be protected, is skipped (`unprotectable`), so a covered system resolver is never left unprotected |
| Excludes | Prefix subtraction in the pure planner (include minus exclude) |
| Broad and special prefixes | Broad check on the original includes before subtraction: IPv4 shorter than `/8` and IPv6 shorter than `/16` are skipped (requires full tunnel). Special ranges `0/8`, `127/8`, `169.254/16`, `224/4`, `240/4`, `255.255.255.255/32`, `::/128`, `::1/128`, IPv6 link-local unicast (`/10`, RFC 4291 section 2.5.6), `ff00::/8`, `::ffff:0:0/96`: a prefix equal to or inside one is skipped; a prefix containing one keeps the remainder by subtraction (`169.0.0.0/8` installs without the link-local `169.254/16`), counted in the work bound. A prefix equal to any tunnel's own host address is skipped; prefixes containing it are kept, since the interface's own host route is more specific. `0.0.0.0/32` in excludes (the local-LAN signal) is ignored, since LAN always wins |
| Special domains | Skipped: single-label domains (requires VPN-wide DNS), `local` and below, `localhost` and below (RFC 6761 section 6.3), `home.arpa` and below (RFC 8375), bare `arpa`, `in-addr.arpa`, `ip6.arpa`. Deeper reverse zones are allowed |
| Families | A route or DNS server of a family the tunnel has no address for is skipped (`familyUnavailable`). Link-local DNS servers and addresses inside the static route-special ranges are rejected as local candidates; structurally invalid literals remain validation errors |
| Caps | Per lease after dedupe: 512 routes including DNS-server and protection host routes; 64 match domains (excess skipped `tooMany`, not a failure); 3 servers. Helper-wide: 2,048 installed routes of every kind across all leases; a connect that would exceed it fails with `networkPolicyTooLarge` (a large profile can block a later one; the error says so). Planner intermediate work bounded at 4,096 prefixes per lease; exceeding it fails the connect with `networkPolicyTooLarge` |
| Local network | Any prefix equal to or inside a connected subnet of an up, running, non-loopback, non-point-to-point interface (bridges included, link-local ignored) is skipped; from M5 on only for a private subnet of ordinary size (decision of 2026-12-31) |
| Profile overlap | Identical prefix or match domain: the earlier-connected owner keeps it and later profiles skip it. When the owner releases it (disconnect or engine exit), remaining leases take it over in connection order. Transport reconnects keep ownership. Nested prefixes and domains are allowed (most specific wins) and shown as informational |
| DNS server reachability | Decided on the effective global plan: longest-prefix selection across every lease's routes, protection routes and foreign routes, after excludes and LAN. A server is usable only when its effective route is this profile's tunnel, either through an installed route or through a tunnel host route this lease adds when no more specific foreign, protection or other-lease route exists. A server that is excluded, on a local network that may take a route (from M5 on: a private one of ordinary size, see the local network row), equal to a system resolver, or effectively routed elsewhere (for example inside another profile's nested prefix) is unusable. Identical DNS host routes requested by two leases follow the ownership rule. A resolver entry is installed only with at least one usable server; otherwise the domains are skipped `serversUnreachable` |
| Resolver | One entry per lease under an opaque per-lease key below `State:/Network/Service/`, written with `SCDynamicStoreAddTemporaryValue` from one long-lived store session; no profile names. The exact entities and members are fixed by the M1a measurements |
| Foreign state | Never modified. Overlaps with foreign resolver entries or routes are reported in diagnostics. An existing route for a planned prefix (`EEXIST`) is skipped, never replaced |
| Health | App-side probe; Degraded is a connection detail, not a lifecycle state; by itself never removes state. With no data arriving either, the rescue of a frozen VPN runs (decision of 2026-12-30) |
| Failure | A failure to install the resolver entry or a non-conflict route error rolls back the attempt's network state and ends it with `networkApplyFailed` |
| Initial publication | Routes and guards are ready before the entry is published. Withhold any DNS confinement claim until an agreed production readiness criterion and the remaining confinement prerequisites are satisfied; the initial-publication exception ends at that agreed criterion. Until then the profile shows that DNS is not yet protected, and lookups may use the physical resolver, as before publication. The deadline is a fixed 10 s, not configurable, measured on a monotonic clock from the resolver add's return; the readiness check must complete by it, and a later pass does not cancel failure handling. On a missed deadline, the helper withdraws its owned resolver entry and keeps the guards installed until the withdrawal is confirmed. Once the withdrawal is confirmed, the connection stays up and shows a visible DNS failure. If the withdrawal stays unconfirmed after the bounded cleanup checks, the guards and the durable cleanup record stay, the profile shows **DNS failed · cleanup pending**, and republication that would conflict is blocked until reconciliation verifies the key absent. The candidate readiness criterion is the separated two-pass rule (measurement 17); production readiness acceptance stays open |
| DNS protected label | A profile shows **DNS protected** only while all of these hold: it has at least one expected resolver entry and every required entry is verified; for each entry, the separated two-pass readiness rule passed by the 10 s deadline for the current publication, every guard the plan requires is read back exactly, the server routes select the profile's own interface, and the network monitor is available, current and has reported no route, interface, guard, key or rendering change since that verification. The label drops at the first observed invalidation, or when monitoring becomes unavailable or stale, before any repair starts. It returns only after fresh verification of the current publication; a repair never reopens the initial-publication exception. Until then, a profile whose configuration is verified shows **DNS configured**. The label stays off in every build until each acceptance result exists: (a) production readiness: the rule quiet in every case of a recorded batch in at least two independent environments, the matrix named by the macOS versions, resolver APIs (`getaddrinfo`, `dscacheutil`, `multiResolver`) and configurations the label covers, with valid capture controls, measured probes between the passes and just after readiness, and a clean full post-readiness window; (b) fail-closed withdrawal and detach, wherever the label covers them, run against the production guard shape, with measurement 13's neighbour skip rule applied to each proposed guard; (c) established-stream confinement: unguarded post-fault physical egress from a held connection, and a guarded run of the same scenario with evidence of a comparable send attempt and no physical egress (PCB timer advance alone is not that evidence). A missing result keeps the label off; connection and publication still follow the existing safety and cleanup rules. Any narrower guarantee, such as new lookups only, needs its own defined and accepted criterion |
| New lookups protected label | A narrower claim than **DNS protected**, shown instead of **DNS configured** while the broad label stays held: **New lookups protected** says two things. While the verified path is healthy, fresh network queries for covered domains use the tunnel's resolver; it makes no claim about answers served from a cache. After the tunnel route is withdrawn or the tunnel goes away, a new UDP query or new TCP connection attempt for a covered domain does not leave on the physical path, to the tunnel's resolver or any other resolver; it makes no claim that such a lookup then succeeds, nor about a lookup or connection already in flight at the fault. It shows only while every condition of the **DNS protected** row other than the acceptance results holds (expected entries present and verified, readiness passed by the deadline for the current publication, guards read back exactly, server routes on the profile's interface, monitoring available and current), and it drops and returns on the same rules. It stays off in every build until each of these acceptance results exists: (a) production readiness on one host: the separated two-pass rule quiet in every case of a recorded batch for each resolver API the label covers (`getaddrinfo`, `dscacheutil`, `multiResolver`), with valid capture controls, a probe between the passes and one just after readiness, each with a measured start or, for an API whose lookup reports no start, a receipt-backed answer whose bounded start lies wholly in the interval, a clean full post-readiness window and the host's port-53 interception verified absent; the single-environment limit is recorded with the result, and no second environment is required for this label; (b) new connection attempts after route withdrawal and after tunnel detach, each as a guarded and unguarded pair on the production guard shape, with the capture control valid, the host's port-53 interception verified absent for the run, physical new-attempt egress observed in the unguarded phase, and in the guarded phase, within the measured window, zero new attempts to the tunnel's resolver and zero unresolved TCP/53 traffic to any other destination (a SYN cannot identify the queried domain, so such traffic leaves the pair inconclusive unless the probe can attribute it), with measurement 13's neighbour skip rule applied to each guard; (c) UDP lookups started after route withdrawal and after tunnel detach, each as a guarded and unguarded pair on the production guard shape, with the capture control valid and the host's port-53 interception verified absent for the run: matching physical UDP egress observed in the unguarded phase, and zero matching physical UDP egress in the guarded phase, counting queries sent to the tunnel's resolver and to any other resolver. The established-stream result is recorded as an observation (no physical held-frame egress observed with or without the guard in the tested windows), and is neither a pass nor a fail of this label |

## Decision log

| Date | Decision | Rationale | Impact | Owner |
|---|---|---|---|---|
| 2026-10-27 | Reject route-special DNS-server candidates and keep `home.arpa` local | User chose both recommended policies; sharing the route-special table avoids drift, and RFC 8375 defines the home namespace as local | Offline candidate/domain filters and boundary tests only; no live DNS change | User, explicit G1/G2 decisions |
| 2026-10-27 | Clarify that `localhost` includes its descendant namespace | RFC 6761 section 6.3 explicitly reserves the whole subtree; label-boundary tests keep lookalikes allowed | Offline domain filtering only; no OS resolver-selection claim | Lead and peer |
| 2026-10-27 | Add `::/128` to special-purpose exclusions | The unspecified IPv6 address is not a usable VPN destination; this is one host, not the IPv6 default route | Offline preprocessor and neighboring-prefix regression tests; no live networking change | User, explicit D2 decision |
| 2026-10-07 | Split into this PRD and PRD #5 | Each is independently valuable; split routing alone replaces the external DNS setup | PRD #5 blocked by this PRD | User |
| 2026-10-07 | Policy with `engine.start`; helper owns the plan | No window where a tunnel is up without routes; reconciliation needs no app round trip; conflicts need the helper's global view | Protocol v3; no new operation | Lead and buddy |
| 2026-10-07 | Prefix subtraction for excludes | Pure, testable, independent of the primary interface | Bounded intermediate work | Lead and buddy |
| 2026-10-07 | No profile schema bump | The v1 codec already refuses a non-null extension, and a bump would make older apps refuse every store | Extension version carries downgrade refusal | Lead, architect review |
| 2026-10-07 | Journal only routes that outlive the tunnel interface | Interface routes go with the interface; journaling them adds ~270 KB rewrites per reconcile | Journal v3 holds protection routes and the resolver key | Lead, architect review |
| 2026-10-07 | Protection host routes for gateways and system resolvers, next hop from the underlying route | "Primary next hop" is wrong for on-link, tunneled and IPv6 link-local next hops; a split route covering another profile's gateway or the system resolver breaks it | One mechanism, shared by reference count | Lead, buddy and architect |
| 2026-10-07 | Rejected: binding gateway sockets to the physical interface in the runner | OpenConnect-only; host routes stay engine-neutral | — | Lead, architect review |
| 2026-10-07 | Takeover when the owner releases | Otherwise a later profile half-works until reconnect; takeover is deterministic because it happens only on release | Re-plan of remaining leases on release | Lead and buddy |
| 2026-10-07 | Protect covered system resolvers with a physical-path host route rather than skipping the covering route | Keeps both the VPN subnet and system DNS working | A pushed server equal to a system resolver is unusable for the tunnel | Lead and buddy |
| 2026-10-07 | Health probe in the app, as a connection detail | Keeps network-response parsing out of root; details are not lifecycle states (PRD #3, 2026-10-03) | Helper reports no `degraded` | Lead, architect review |
| 2026-10-07 | Health never tears down | A probe cannot tell a connect in progress from a dead tunnel; removing state mid-connect broke live tunnels | Disconnect and engine exit still clean up. Narrowed on 2026-12-30 for a VPN that receives nothing at all | Lead |
| 2026-10-07 | User-specified search domains only | Metadata keeps only one default domain (GlobalProtect extras are dropped and reported as the `searchDomains` overflow kind, which blocks neither routes nor DNS; amended 2026-12-01); pushed search lists caused slow short-name lookups | `dns.searchDomains` list, default empty | Lead and buddy |
| 2026-10-07 | Measurements first | Results change the journal record and PRD #5's feasibility | M1 starts with a root-lane spike | Lead, architect review |
| 2026-11-19 | Route-only slice may start before M1a closes (partial reversal of "Measurements first") | Routing from the app depends on measurement 6, now recorded on the current build; the DNS contracts depend on measurements still open | Route applier, actor, single-profile route plan, protection routes and recovery proceed; DNS contracts, M3 and M5 acceptance keep their measurement gates | User, proposed by lead and peer reviewer |
| 2026-10-07 | Reconnect needs no gateway re-resolution check | `TunnelSession.swift` installs `openconnect_override_getaddrinfo` returning the pinned numeric address | Regression test only | Lead, buddy and architect |
| 2026-10-07 | Review round 2: DNS usability on the effective global plan; underlying-route selection ignores every helper route; ambiguous `intent` records and changed resolver values are left and reported; helper-wide 2,048-route cap restored; special ranges subtracted from enclosing prefixes; startup removes protection routes only after runners are reaped; attempt-scoped cancellation | Closes nested-prefix misrouting, stale next-hop reuse, unproven deletions, unbounded aggregate work and a startup routing loop | Planner, applier, journal and recovery contracts | Lead and buddy |
| 2026-10-08 | Split M1 into M1a (measurement spike) and M1b (contracts and one profile's routes) | Measurements can amend the contracts; a docs-and-harness PR before the implementation PR keeps both reviewable | M1b blocked by M1a; M2 blocked by M1b | User |
| 2026-10-07 | Never remove routes or keys the helper cannot prove it created | Ownership-scoped cleanup (PRD #3, 2026-09-26) | Foreign stale state is reported | User (PRD #3) |
| 2026-11-23 | Pursue the covering /31 reject guard as the fail-closed DNS candidate; measure its neighbour cost next | Measurement 13 stage 1 gave the host-guard shape no healthy-path admission: the tunnel-scoped route alone did not carry the DNS-only lookups, and the guarded candidate stayed inconclusive. The /31 is the most specific covering prefix that coexists with the tunnel's unscoped /32, and it also covers the adjacent address. The established-stream prerequisite stays open regardless | Stage 2 measures neighbour reachability with a probe that succeeds before installation, then compares it during installation and after removal (a failed baseline leaves it inconclusive). Any product proposal must skip a resolver whose neighbour is in use, already protected or cannot be assessed. Installing a guard only after route loss is rejected (publication gap) | User, recommended by lead and peer reviewer |
| 2026-11-25 | Accept and disclose an initial-publication interval in which matching lookups may use the physical resolver; it ends at an agreed production readiness criterion | Measurement 14 saw one matching physical query about 40 ms after a first publication. Measurement 15 saw none in three sampled 10 s windows after the first tunnel-server answer (116 to 177 ms after the add); it did not sample the add transition. Neither establishes the interval's maximum duration or a mechanism that would prevent it. Before publication the same names already use the physical resolver | Narrows the fail-closed requirement for this interval only; the lifetime path-confinement invariant after it is unchanged, and the established-stream prerequisite stays open. Open: the production criterion (a positive answer is a health signal, not proof of confinement; a read-only configuration checkpoint is the candidate for a "DNS configured" state), the deadline, and missed-deadline cleanup. Publisher activation stays held until those are agreed | User, recommended by lead; peer reviewer preferred keeping the strict requirement |
| 2026-11-25 | On a missed initial-publication deadline, keep the connection up with a visible DNS failure, after a verified withdrawal of the owned resolver entry | Routed traffic keeps working, and no entry stays published that has not reached the readiness criterion. Failing the whole connection on a DNS rendering delay was rejected as too disruptive | Guards stay installed until the withdrawal is confirmed. The deadline value is proposed from the readiness measurement; the criterion and an unconfirmed withdrawal stay open. Publisher activation stays held | User, recommended by lead and peer reviewer |
| 2026-11-25 | Wait a fixed 10 s, from the resolver add's return on a monotonic clock, before starting missed-deadline handling; not configurable for now | Measurement 16 found a single passing checkpoint insufficient: matching physical questions overlapped it in all three cases. Measurement 17's separated two-pass rule (a confirming pass starting at least 100 ms after the run's first pass ended) was quiet in all five cases, with readiness 174 to 179 ms after the add on one host. Those times do not calibrate the timeout or bound physical exposure; 10 s leaves room for slower hosts and resolver load without leaving a broken publication unreported | The 10 s limits waiting before failure handling starts; the readiness check must complete by it, and a late pass cannot cancel withdrawal. The two-pass rule and measurement 17's polling schedule are the candidate criterion. Open: production readiness acceptance, an unconfirmed withdrawal, established-stream confinement. Publisher activation stays held | User delegated to lead and peer reviewer; agreed by both |
| 2026-11-25 | An unconfirmed missed-deadline withdrawal: up to three cleanup checks over about 5 s with at most one delete; then keep the guards and the durable record, show DNS failed · cleanup pending, and leave release to reconciliation | Deletion authority ends at the delete attempt, whatever it returns (`ResolverOwnership`), so a retry that deleted again could remove a key another session wrote. Releasing the guards on an unverified state could allow traffic to the guarded resolver address to take the physical path while the owned entry remains published | While live deletion authority remains, a failed journal commit or pre-delete read is retried on the same publishing session; after the delete attempt, retries only read, and an equal value seen later does not restore deletion authority. If the key is present or unreadable, the profile reports cleanup pending and the guards stay. On helper restart or later reconciliation, absence is verified and the durable record cleared before the guards are released; the stay-up outcome applies once the withdrawal is verified. The resolver recovery contract (`ResolverOwnership.recover`, implemented offline on the route-slice branch) is not yet wired into startup or reconciliation; wiring it is required before publisher activation | User delegated to lead and peer reviewer; agreed by both |
| 2026-11-26 | Define when a profile may show **DNS protected**, and show **DNS configured** once configuration is verified, while the protection claim remains unavailable | Measurement 17 supports the separated two-pass rule as a candidate on one host only, and measurement 12e left established-stream confinement open, so a broad protection claim would rest on unmeasured cases | The label needs current per-entry verification, live monitoring and three acceptance results (cross-environment readiness, fail-closed withdrawal and detach, established-stream confinement); it drops before repair. A narrower "new lookups protected" claim is rejected for now: it would need its own defined guarantee | User delegated to lead and peer reviewer; agreed by both |
| 2026-11-26 | Add a narrower **New lookups protected** label with its own acceptance results, and keep **DNS protected** held | With the host's port-53 proxy off, established tunnel-sourced flows showed no physical held-frame egress with or without the guard, no relevant unguarded control with physical held-data egress has been found, and the broad label's established-stream result stays unmet. New connection attempts did go physical without the guard and not with it | The narrower label needs readiness, guarded and unguarded new-attempt pairs for withdrawal and detach, and post-fault UDP results, all with the proxy state verified; the broad label and its established-stream item are unchanged | User, recommended by lead and peer reviewer |
| 2026-11-26 | Accept readiness evidence from one host for **New lookups protected** | No second Mac is available | Result (a) for the narrower label needs every covered resolver API on one host, with the single-environment limit recorded; the broad **DNS protected** label keeps its two-environment requirement | User |
| 2026-11-26 | Let a receipt-backed answer with a bounded start stand in for a measured probe start in result (a) | `dscacheutil` runs as its own lookup process and reports no start time, so its start is known only between the spawn and the observed completion. A process bounded only by its stop is never counted, because it may not have looked anything up | Result (a) is met on this host: the separated two-pass rule was quiet in all five cases under each of `getaddrinfo`, `dscacheutil` and `multiResolver` at 451a7e6, with valid controls and a clean full window. Port-53 interception was inactive: the extension's content filter, DNS proxy and transparent proxy sessions logged their disconnects at 15:54:57, 15:55:00 and 15:55:03 that day, with no reconnect logged through the end of the run; as corroboration, its agent was disabled, its process was not running, the preflight logged no accepted flow, and neither did the run. The label stays off until results (b) and (c) cover `dscacheutil` | Lead and peer reviewer, under the user's delegation |
| 2026-11-27 | Count only a new TCP connection attempt as the unguarded positive control for result (b); a UDP-only control leaves the pair incomplete, with no further window extension | Measurement 12i extended `dscacheutil`'s withdrawal window to 90 s: its unguarded phase sent six matching physical UDP queries after the fault but no new TCP segment or SYN, and the generic grader still emitted `tcpConfined`. Relaxing (b) after seeing that result would weaken the claim on the data that failed it | Result (c) is met on this host and build for `getaddrinfo`, `dscacheutil` and `multiResolver` after both faults: both `dscacheutil` pairs completed within the extended deadline with matching unguarded physical egress and none guarded. Result (b) is met except for `dscacheutil` after route withdrawal, so the label stays off. Port-53 interception stayed inactive for the run: the extension's agent stayed disabled with no process running, and the preflight and the whole run window logged no accepted flow; the stop evidence is the disconnect recorded on 2026-11-26 | Lead and peer reviewer, under the user's delegation |
| 2026-11-27 | Widen the route-only slice to M2's routing parts before M1a closes | The open M1a results (offline publication, default-resolver shape) concern DNS publication, not routes; the single-profile slice passed live and lane checks; the user wants long build stretches with rare combined test sessions | Cross-lease route ownership and takeover, protection routes shared by reference count with `RTM_CHANGE`, pushed excludes by subtraction and foreign-route skips may be built behind the route-slice flag. DNS publication, M1b's DNS contracts, M3 and every DNS label stay held. Live and lane checks are queued for one combined session | User |
| 2026-11-27 | Amend "User-specified search domains only" to what the app controls: it omits `SearchDomains` and adds no pushed search list | Measurement 3: in the tested configuration, with `SearchDomains` omitted or empty, macOS still searched the match domain and short names resolved through it. The pushed long search lists behind the original decision stay unused | Short names under a profile's own match domains may resolve through that profile. The default policy no longer promises "no search domains". A lane-only measurement of the undocumented `SupplementalMatchDomainsNoSearch` key is queued; that key is not part of the product contract | Lead and peer reviewer, under the user's delegation |
| 2026-11-27 | Record measurement 2's observed result in place of its expectation, and reword M3's acceptance around the disclosed initial-publication interval | Run 2: the tested unguarded route withdrawal let matching queries onto the physical path. M3's "no query leaves while the resolver is installed" conflicted with the accepted initial-publication interval (2026-11-25) | The lifetime path-confinement and loopback-guard decisions are the response to measurement 2. M3 keeps post-readiness confinement and names the interval; the 10 s deadline starts failure handling and bounds neither exposure nor withdrawal. Measurement 7's prevention and recovery design waits for a queued measurement 7b (assign-first and tunnel-first order; equal, covering and more specific tunnel prefixes; route selection and LAN reachability before the collision, after withdrawal and through a settle window); production address reassignment stays out of the design until that evidence supports it | Lead and peer reviewer, under the user's delegation |
| 2026-11-27 | M2 takeover: when a lease releases a route another connected lease needs, the other lease adds it after the release, and the gap is disclosed | Moving the route between tunnels in place needs kernel and crash-recovery evidence not yet gathered; refusing takeover would leave the surviving lease silently without the route until it reconnects | Between the release and the add, or for longer if the add fails, traffic for that prefix follows the next route, which can be the physical default. No bound on the gap is promised. A takeover only adds routes | User, recommended by lead and peer reviewer |
| 2026-11-27 | Accept for M2 that the sign-in traffic before `engine.start` is not protected | The helper learns the gateway at `engine.start`; carrying it at lease creation is a wire change outside the M2 routing exception | Matters only when another connected lease's routes cover the new profile's gateway. Recorded as a known gap; the start itself is refused before launch when its gateway cannot be protected | User, recommended by lead and peer reviewer |
| 2026-11-27 | A failed takeover or a route-cap overflow never ends a connected lease | Tearing down working routes for a partial failure is more disruptive than a visible skip | The lease stays connected; its details list each prefix not routed and why. Protection routes count toward the per-lease 512-route limit, as the policy limits already state | User, recommended by lead and peer reviewer |
| 2026-11-27 | M2 routing is built in this order, with several concurrent route-slice leases admitted only in the last step | The safeguards for concurrent leases (gateway protection before launch, release ordering, multi-lease crash recovery, re-pointing) must exist before a second lease can start | Steps: journal key uniqueness and atomic transfer behind an on-disk format that pre-M2 helpers refuse; the pure cross-lease and release plans; ownership, gateway protection at admission, release order and two-phase recovery on the single-lease path; re-pointing with both route identities journaled before the kernel change; then admission of several leases, the owner on the wire and a route-slice protocol bump. The `RTM_CHANGE` lane case is queued for the combined session; live re-pointing waits for its readback | Lead and peer reviewer, under the user's delegation |
| 2026-12-01 | Engine metadata overflow is typed: `dnsServers`, `splitDNSDomains`, `routePrefixes`, `searchDomains`. The route plan refuses only `routePrefixes`; the DNS plan accepts an empty overflow set or `searchDomains` alone | A live GlobalProtect connect failed with "the gateway sent more settings than supported" and no routes. The likely cause: gateways routinely push several search suffixes, and any overflow refused the whole plan. On the 2026-12-01 live rerun (`bc4b2df`) the profile applied its routes; the original overflow kind remains unconfirmed because app status carries only the aggregate Boolean. A truncated include or exclude list must still refuse, since a dropped exclude could send excluded traffic into the tunnel. The 1,024-option scan counts only DNS headers, so hitting it is a DNS kind | Route refusal text reads "the gateway sent more routes than supported" (wire token `metadataOverflow` unchanged). DNS and search overflow never block routes. The DNS plan still refuses on `routePrefixes` (server routes use the pushed excludes), `splitDNSDomains` and `dnsServers`. The details' omitted-entries notice shows for any kind. A reconnect whose metadata differs only in DNS or search overflow keeps the same route policy | User (chose the fix), design by lead and peer reviewer |
| 2026-12-01 | Runner frame version 2 carries the overflow kinds as a sorted token array; `engine.status` keeps the aggregate Boolean | Runner and helper ship together, so a version bump makes old and new frames refuse each other instead of crossing silently. The app needs only the aggregate, and keeping the Boolean leaves every IPC version and app decoder unchanged | Version 1 frames are `unsupportedFrameVersion`; a Boolean, unsorted, duplicate or unknown overflow value in a runner frame is an invalid body. On `engine.status`, `overflow` is true when any kind is set; a decoded true is the conservative `routePrefixes`, never a harmless omission | Lead and peer reviewer |
| 2026-12-01 | Split DNS names the engine drops beyond its 32-name metadata cap stay a DNS refusal | Those names never reach the helper, so they cannot be skipped one by one; DNS published for a partial list would silently resolve the missing names elsewhere | Distinct from the helper's 64-match-domain cap after dedupe, whose excess is skipped `tooMany` and is not a failure. Routes are unaffected | Lead and peer reviewer |
| 2026-12-01 | IPv4 same-kind unscoped re-pointing enabled; IPv6 stays off | Run C's `network-repoint-readback` passed on 2026-12-01: an unscoped IPv4 host route through an address next hop, changed in place with `RTM_CHANGE` to another address next hop on the same interface and on another interface, read back exactly as the target each time with the previous identity gone; cleanup and the baseline restore passed. That is the agreed evidence gate for this scope. IPv6 re-pointing was not exercised | Production helpers execute a re-point only when it stays an unscoped IPv4 address-to-address change (`Repoint.executable`). On-link (`link` to `link`) changes were not exercised either and stay off with IPv6, scoped routes and gateway kind changes: those keep the existing path (a connect withholds the new lease's covering prefixes as `unprotectable`, or is refused when an installed route needs the record; a release keeps the stale record with its holder cleanup pending). A live shared-protection re-point is queued for the next combined session | User, recommended by lead and peer reviewer |
| 2026-12-02 | Record measurement 7b and narrow measurement 7's consequence to the equal key; LAN recovery stays withdrawal-first, and production address reassignment stays out of the design | Measurement 7b (Run B, 2026-12-01, fake-Ethernet fixture, route and source selection only): when the LAN prefix contains a more specific tunnel prefix, the tunnel route captures its addresses in both orders, and withdrawing it restored LAN selection at the first sample; a covering tunnel route never displaced the LAN's connected route; an equal-key tunnel route installed before the LAN suppressed the connected route for 10 s and for 10 s after withdrawal, and only removing and re-adding the LAN address restored it; in the other order the kernel refused the tunnel route with `EEXIST` | M5 acceptance gains the LAN-appearance checks: when a new LAN prefix contains an installed, more specific tunnel prefix, reconcile withdraws that tunnel route and verifies LAN selection for an address it captured beforehand (IPv4 fixture; real-interface validation open); an equal-key LAN under an installed route is detected and reported, with recovery open. The 2026-11-27 row stands. Not established: IPv6, real interfaces, DHCP, delivery, convergence after 10 s | Lead and peer reviewer |
| 2026-12-02 | Measurement 7's equal-key design: prevent with a pre-install local-network check, recover by withdrawing the owned tunnel route and suppressing its reinstall while that LAN assignment stays active; never reassign addresses or add interface routes; splitting a pushed prefix into halves is not adopted | Measurement 7b: an equal-key tunnel route installed before the LAN suppressed the LAN's connected route, withdrawal alone did not restore it within 10 s, and only removing and re-adding the LAN address did; in the other order the kernel refused the tunnel route. Address reassignment changes the user's interface and is outside the helper's authority. Splitting the prefix into two halves would avoid the equal key, but whether the kernel keeps a connected /24 beside two tunnel /25s, and how selection, source choice and delivery behave in each half, is unmeasured | Prevention: the existing local-network rule, with the LAN prefix derived from each interface's assigned address and mask (not from the route table, where the connected route may be missing), skips an equal prefix at install time. Recovery (M5): on an equal key with a verified owned tunnel route, withdraw it, suppress its reinstall while that LAN assignment stays active, then verify the connected route and LAN selection return; if they do not, report **LAN recovery incomplete** and suggest reconnecting the interface (a manual step whose effectiveness needs live validation). A LAN known at install time always takes precedence (its equal prefix is skipped, never split). Splitting stays only a candidate mitigation for a LAN that appears after installation, pending measurement 7c and planner tests for child-key conflicts, route caps and rollback when the second child fails | Lead and peer reviewer |
| 2026-12-13 | Splitting a pushed prefix into halves is rejected, also for a LAN that appears after installation; the 2026-12-02 equal-key design stands | Measurement 7c (2026-12-11, fake-Ethernet fixture, selection and receipts): two tunnel halves kept the LAN's connected /24 present in both orders, but while installed they captured the whole LAN range (the LAN-scoped lookup found no route), so splitting gives the LAN no precedence; a LAN equal to one half reproduced the equal-key suppression one level down. Because the LAN is unknown at install time, splitting would have to apply to every pushed prefix, doubling route use against the per-lease cap and adding a partial-install rollback case, and restoring LAN selection at the first fixture sample after withdrawal (when the LAN equals the original prefix) does not justify the added routes and rollback complexity | M5 keeps install-time prevention, verified withdrawal, reinstall suppression while the LAN assignment stays active, and **LAN recovery incomplete** with the reconnect suggestion, a manual fallback whose effectiveness needs live validation; its acceptance gate stays open. No split criteria are added. Delivery to a LAN host, IPv6 and real interfaces remain unverified | Lead and peer reviewer |
| 2026-12-19 | M3 proceeds as a DNS slice inside route-slice builds, in steps: D1 production pieces offline (the store session, journal v6, guard derivation, recovery), D2 dormant wiring, D3 fault-first lane cases, then one supervised fixture run. Publication stays held in every route-slice build; only a separate, default-off fixture activation, bound to the authorized fixture, profile, endpoint and exact server and domain tuples, may publish, and real profiles stay held | The route slice is live-tested, but established-stream confinement and production readiness remain open, and a `.test` name or documentation address alone does not identify the fixture (any gateway can push them) | Contracts frozen for this slice only (the full M1b freeze stays open): the entry is nonempty scoped domains with usable IPv4 servers, no search or default entity, no `InterfaceName` (measurement 9b); a guard is the masked `/31` read back exactly, admitted only when its neighbour is positively known unused in the owned fixture, rechecked before mutation and counted against the caps. Journal v6 (route slice reads {1, 2, 3, 5, 6}) holds at most one resolver and three guards per engine and is written while any engine, live or exited, holds such a record; v5 or v2 returns only once every record is dropped on a verified outcome, and every engine-clear path keeps an engine that still holds DNS cleanup. Recovery prunes only on proven absence; only the original live session deletes; a guard is forgotten only after post-delete absence. `markUp` follows a successful add or a deliberate publication skip, readiness runs after it; a proven-clean hard add failure is `networkApplyFailed` with rollback; a confirmed withdrawal after missed readiness stays up as **DNS failed**; an uncertain add or withdrawal keeps guards and records. The status field is tested across both peer generations (absent, null, each state including `publicationHeld`) within the IPC budgets, negotiated or with a protocol bump if the older decoder refuses it; both protection labels stay off. A configd restart is simulated offline: revalidate the attempt, routes and guards and prove the prior key absent before a fresh publication; live automatic re-add stays held | Lead and peer reviewer |
| 2026-12-19 | D2 fixture DNS activation (agreed with the review peer over three rounds): only for an explicit, default-off session case, the root session broker launches the digest-verified fixture from its root-owned staging (directories 0755, executable 0555) as the validated invoking user, with privileges dropped before exec, and reads each slot's ready pin from its own child. The slot profile IDs and the fixture state directory are bound in the approved run arguments before the single sudo prompt. The runner revalidates the profiles against the child's pins; the broker activates only on a pass naming the bound IDs. The record (root-owned, 0600, atomic write, at most 4 KiB, at most 2 h) carries the fixed per-slot servers, .test domains and unused /31 partners, the loopback endpoint, the child's pin and its owner (run ID, broker PID and start time), under an exclusive lock held for the broker's life. The helper re-reads it at every publication decision, on every reconnect, every 15 s while published, and at expiry, and treats it as absent when the owner process is gone or unreadable; absence, expiry or a mismatch withdraws a published resolver through the normal path, keeping guards until resolver absence is verified and keeping records on uncertainty. The broker revokes on fixture exit; the runner keeps every attempt-bound connect and disconnect; teardown always revokes, then stops and reaps the fixture, and ends with exit 9 and evidence when withdrawal cannot be verified. | A runner-supplied pin cannot prove which local server answered; the fixture must be ready before activation; revocation must not depend on the broker surviving. Rejected: the broker writing a record from runner-reported pins, activation after the check window opened, and revocation by expiry alone. | The fixture DNS case moves fixture launch from the user-side runner into the broker; the existing fixture phase is unchanged when the case is off. The helper gains a revalidation timer and an owner-liveness check. | Lead and peer reviewer |
| 2026-12-22 | D3c scoped-DNS lane cases and their evidence scope | The route-slice lane runs the helper in its own process with a private store, so it can hold the activation record itself (the broker's writer, lock and ownership-checked withdrawal, owned by the root lane process) and push slot A's tuple from its own gateway with the include that routes the server. Some faults cannot be produced without changing production code or the host's configd | Two root lane cases: `dns-readback-drift` (the run's one publication identified from the v6 journal and matched in the store and kernel, re-read, then only its key removed; **DNS failed** reported while the engine stays up, the tunnel route kept, the guard and records released, and no re-add across two 15 s revalidation intervals) and `dns-crash-recovery` (startup recovery in a fresh coordinator in another process, not a launchd restart: before recovery the key is gone with the dead helper's store session while its v6 records and the guard row remain; after it, no key, guard, include row or rendering and an engine-free v2 journal). Missed readiness, hard-add rollback, store-session loss and a crash with the key still present stay covered offline only | Lead and peer reviewer |
| 2026-12-22 | D4: the supervised fixture run is an opt-in `--dns-supervised` branch of check two at once: the person answers B's challenge in the app; B's own tracked connect must reach connected by its token and exit before one deadline; both resolvers and guards side by side with two leases, a lookup through each, and B's disconnect leaves A exact with A still resolving | The challenge has no command-line or control-socket answer path by design (PRD #20), so B's publication and delivery need a person; check A, check B and the guarded quit stay unchanged, and nothing changes without the flag | Answering from the runner (adds an answer path the app deliberately lacks); a separate B-only check after the others (proves B but not A beside it or after it); pausing or raising the broker's 2-hour fixture window (the 5-minute wait fits it, cut short 10 minutes before the activation expiry or the window end); treating a result for another attempt as a plain failure (ownership is then unknown, so exit 9 at once); refusing shared or nested domains in the activation record (the fixture's two domains are fixed and disjoint) | Lead and peer reviewer |
| 2026-12-22 | D5: the status carries the DNS details (protocol 0x7F04): `network.dns` is `{state, plan, skippedDomains}`. A new `notApplied` state covers pushed DNS with no server or no accepted domain (it was hidden as null). `plan` (servers, match-domain count, skipped servers with reasons) is required with `configured`, the last attempted plan or null with the failure and cleanup states, and never present with `publicationHeld` or `notApplied`. `skippedDomains` lists every skipped pushed domain with the helper's reason, unbounded beyond the metadata's 33 domains. The app calls only a configured plan configured and shows the metadata counts only when there is no DNS state, without the stale "routes only" wording | Live diagnostics need what was configured and why anything was skipped; the helper stays the authority for skip reasons. The maximal status frame measures 35,066 of 65,536 bytes and 577 of 1,024 nodes | Listing every match domain (repeats the request in every frame for little diagnostic value); app-side re-derivation of skips (duplicates helper policy); a capped skip list with overflow (the metadata bound already caps it at 33) |
| 2026-12-22 | Measurement 18 (design): measure the shipped two-pass readiness on the production path in a route-slice lane batch, bracketing when the configured label became observable from 10 ms status samples ([L, C], with R <= C but no lower bound on R, since the label is published after R), using C as the conservative boundary, leaving traffic before C unassigned rather than in the disclosed interval, using monotonic capture timestamps if the build verifiably has them, else mapping wall time through clock pairs sampled every 100 ms during the capture with any discontinuity or bound above 1 ms inconclusive, capturing every non-loopback, non-helper interface and monitoring the inventory and routes for the whole case (any uncaptured path or monitoring gap prevents quiet), and grading fresh post-readiness lookups and late packets after C separately, and recording readback-drift invalidation latency as an observation | The rule was measured only behind the spike lane's publisher; the shipped lifecycle needs its own evidence. The bracket avoids a wire change; one host gives candidate evidence scoped to that host and build | Exporting the readiness instant on the wire (a wire change for a measurement); requiring the label to drop within one status sample of a drift (the configured driver re-reads every 15 s and does not watch guards or routes). Production readiness acceptance, real-profile publication, and the broader invalidation contract stay open; DNS protected keeps its two-environment requirement |
| 2026-12-24 | D3c diagnostics: the status says why a DNS lifecycle failed (protocol 0x7F05). `network.dns` gains `diagnosis`: the first failure (kept through cleanup), whether the resolver add happened, graded polls, evidence misses, ungraded polls and the last graded poll's readiness reasons (null before any, empty when it passed), from one snapshot of the driver per step. Closed reasons and bounded counts only: no address, domain, stored value or OS error text. The lane renders it in the `dns-step observed` record. | The first live S7 run reported only `dns failed` with a plan present, which cannot tell a readiness failure from a revocation or a failed add, nor which checkpoint condition never held; helper children have no stderr or unified log, so nothing else recorded it. Rejected: a lane-only stderr line (absent on the product path, and the driver child's stdio is not captured). |
| 2026-12-25 | D3c evidence while published: when a scoped-DNS lane case never sees DNS configured, it reports up to four read-only looks (at 0, 1.5, 4 and 8 s from the first sight of the published journal record) each pinned to the attempt by a journal read before and after it, with the time since that first sight (not since the add), the readback match, the rendered resolver's count and shape, the selected interface per fixture server and the journaled guard's match, plus one look after the timeout as cleanup evidence. Labels, counts and times only. One rendering reader serves the whole wait, and the case fails if its child is not reaped. | The lane waits 60 s, but the helper withdraws an unready publication after 10 s, so evidence read after the timeout describes the cleanup, not the failure. The status diagnosis names the condition that never held; the looks show what the host held instead, so one failed run should narrow the cause; a timing or visibility question may remain. Rejected: verbatim resolver output or stored values, which can hold a host's private configuration. | Lead and peer reviewer |
| 2026-12-28 | DNS pilot: scoped DNS may be published for exactly two real OpenConnect profiles ("Profile A" and "Profile B") in route-slice builds, before the M3 acceptance evidence is complete. It is off until an administrator creates the root-owned pilot directory. A grant then names the user, each profile's exact endpoint, certificate pin, servers and domains, and an expiry of at most 30 days; it is read fresh on each check, and any difference holds publication. The helper only leaves a proposal; a separate administrator command shows it, asks on a terminal and writes the grant, with no helper request added. A guarded server's `/31` neighbour is pinned to the attempt's own tunnel when that tunnel already carries it, else DNS stays held. Equal or nested names across VPNs are refused. A lost route, revocation, expiry or store restart withdraws DNS, and only a reconnect publishes again. The app says at most "DNS configured", never "protected". | The user asked to use the app for daily work ("id like to start using the app for vpn//routing/dns ... and we test while we use it") with both profiles ("i want both", profile names omitted), and accepted that a work name may briefly reach the normal DNS server while connecting or after a drop ("i am ok with that risk"). | Protocol 0x7F06 (`network.dns.hold`, `routeLost`). Order: a green gate and the `dns-pilot`, `dns-pilot-store-restart` and `dns-pilot-sleep` lane batches, the last two opt-in and started by a person; then one real profile is approved, and a network change is its first check, since the loopback fixture has no real gateway path; then its disconnect and cleanup are verified; only then is the second approved. A disconnect or helper restart starts recovery; the previous tooling is started again only once the app's resolver, guard, routes and lease are verified gone. 15 s is the revalidation interval, not a bound on withdrawal: the lane records the measured time from loss through guard release separately, before a faster check is considered. GlobalProtect runs over TLS only, and a reconnect the watchdog ends needs a manual connect with a new sign-in. M3 acceptance stays open: this is not evidence for it. | User; design by lead and peer reviewer |
| 2026-12-28 | A connected attempt ends when its own split routes are gone. In route-slice builds the helper reads the attempt's split routes back every 5 s, takeovers included and DNS server host routes excluded. A complete read that proves one absent or replaced ends the attempt at once as `routesLost`; two unreadable reads in a row end it as `routesUnverified`, which claims nothing about the routes. Checks pause during a transport reconnect, and a count never carries across one. Nothing is repaired or re-added: the normal teardown runs and the user reconnects. | The first root run of `dns-pilot-store-restart` failed: after a configd restart the split include was not on the tunnel. The system log shows the new configd flushing IPv4 routes one second after it started. Until now nothing read the split routes after connect, so the app would have stayed "connected" without them. | Protocol 0x7F07. Supersedes the pilot row for a store restart: when it takes the split routes, the attempt ends instead of only withdrawing DNS. Losing only a DNS server host route still withdraws DNS and keeps the tunnel. 5 s is a polling target; the lane measures loss, report and cleanup separately, in the new `dns-pilot-include-loss` case and in `dns-pilot-store-restart`, which stays failed until a live run shows the visible end and the clean state. | Lead and peer reviewer |
| 2026-12-29 | The first real profile may be approved before the `dns-pilot-sleep` batch has passed. Sleep and wake with scoped DNS published stay unverified, and the person disconnects before the Mac sleeps until a run shows otherwise. | The user does not want sleep tests now ("i dont want to test any sleeps now, we should do our best implementation without sleep tests"); a scripted sleep was allowed, but another program kept the Mac awake, so the batch was skipped. | Changes only the order in the pilot row. `dns-pilot` and `dns-pilot-store-restart` passed as root on 2026-12-28 and the live app run on 2026-12-29. After the configd restart the include, the guard and the key were all gone before the attempt ended, so the guard does not outlast such a flush. | User; recorded by lead |
| 2026-12-29 | An approval may add names the gateway does not push. The administrator command takes `--also NAME` with `--only PROFILE_ID`, shows the added names apart from the gateway's, and writes them into that profile's grant entry. The helper then publishes them with the gateway's own names, to the same servers. A connection's proposal never contains them, and a change in what the gateway asks for still holds publication. Single labels and special-purpose names are refused, and added names count in the check for equal or nested names across VPNs. | A gateway may push only some of the domains its servers answer for, and the person used the others through the local resolver setup this work replaces. | Pilot builds only; the profile's own extra domains stay M4 work, and replace this when they land. Whether an added name's addresses are reachable still depends on the gateway's routes, so each added name is looked up and its route checked once in use. | User; design by lead and peer reviewer |
| 2026-12-29 | An approval the user typed may be reused without asking for 30 days. The administrator command keeps a root-owned record of each typed approval, bound to the user and the profile, all in one file. `renew` then issues exactly those entries, for at most 7 days and never past the 30, without a terminal. It refuses when a record is missing, ended or another user's, when a waiting request differs in endpoint, pin, servers or names, when names compete, or when the approval in place holds another profile or other settings. Reuse never moves the 30 days. `remember` keeps the approval in place for reuse after a typed yes, with no VPN connecting. `revoke` ends all reuse first, in one step, unless `--keep-earlier` is given. A first approval, an ended one and any change still need a typed yes. | The user asked that sessions approve without them and run as unattended as possible, and takes starting a session as consent. | Amends the pilot row's "asks on a terminal". The helper is unchanged: it still compares each live connection with the grant and publishes nothing on a difference. It cannot see a server that answers differently under the same identity and settings, so sessions keep their resolver and route checks. The session issues the grant with every profile disconnected, since a new grant ends publication under the old one. | User; design by lead and peer reviewer |
| 2026-12-30 | The user can switch off single reported routes of one VPN. A left-out range goes nowhere through that VPN, at the next connect. Traffic to it may use the normal network when no other VPN carries it, and the editor says so next to the switch. Blocking it instead, free entry of ranges and applying while connected are not in this slice. | Two VPNs in daily use overlap; the more specific route wins, and the user wants to choose which VPN carries the addresses. | First slice of M4, extension version 1. An older app refuses a profile file with a policy and leaves the file as it is, so going back needs the routes switched on again or the earlier copy of the file. | User; design by lead and peer reviewer |
| 2026-12-30 | A tunnel address that is a DNS server or a router of this Mac is refused; other addresses in the local network are not | Refusing the whole local network would end connections that work today, when a VPN hands out the same range as the user's own network | Other devices in the local network stay uncovered | User |
| 2026-12-30 | A VPN whose DNS servers are silent and that receives no data for 3 minutes is reconnected once by the app with the session it has, and ended if that does not help | A frozen tunnel otherwise stays "connected" until the user notices; a wrong rescue costs a short interruption, because received data rules it out | Narrows "health never tears down" (2026-10-07): a silent resolver alone still only warns | User |
| 2026-12-31 | When a local network holds all addresses of one of a VPN's routes, the VPN leaves them to the local network, at the connect and while connected, tells the user, and takes them back afterwards. The same limit holds at both moments: only private ranges of ordinary size (IPv4 a /16 or smaller, IPv6 a /64 or smaller); against a larger or public range the VPN gets its route, if the helper can install it. A DNS server inside such a range is judged by its effective route. | Until now this was decided only once, at the connect. A Mac that moves to such a network while connected would lose the devices in it. A larger or public range could be a network that wants to draw the VPN's traffic to itself. | Part of M5. The connection stays up; only that route goes. Narrows the 2026-12-02 design, which named no size. A route that covers this Mac's router is left out unless a more specific route to the router stands outside the tunnel. Known limit: when the route of a larger or public network already stands for exactly the VPN's range, macOS refuses the VPN's route; Zeo lists it as held by another route and sends no notification. | User, recommended by lead and peer reviewer |
| 2026-12-31 | The user can add names to a VPN in its profile. The gateway's DNS servers answer them, each with everything below it, also when the gateway names nothing itself. They need the same approval as the gateway's names and are kept apart from them in the request, the approval and what the administrator command shows. An approval matches when the gateway's names are exactly the approved ones. A name of the profile that is not approved, there or by `--also`, is left out alone and asked for, and the approved names keep working; `renew` still needs all of them. A name taken out of the profile is not published any more and needs no new approval; one added by `--also` stays until the approval changes. | A gateway may push only some of the names its servers answer for. Kept apart, a gateway can never pass a name off as the user's. | Slice of M4, extension version 3 and protocol 0x7F0B. A helper from before this refuses an approval file that contains such names, for every VPN in it: after going back to an older version, VPN DNS needs a new approval. | Lead and peer reviewer |
| 2026-12-31 | A name that two VPNs want stays with the one that connected first, and the later one publishes its other names. Its approval is still matched against everything it wants. A name inside or around another VPN's still holds all names of the later one. The later VPN gets a freed name only when it connects again, and the status says so (`heldByOtherVPN`). | Before this, one shared name cost the later VPN all its names. Which of two nested resolvers macOS asks has no accepted measurement. | First step of the profile overlap row. Taking a freed name over by itself, in connection order, stays open: replacing a published entry first needs a proof that no lookup goes to the normal DNS in between. | Lead and peer reviewer |
| 2026-12-31 | The user can set up to three IPv4 DNS servers for a VPN. They take the place of all the servers its gateway sends, also when it sends none. They go through the same checks: a route of this VPN must lead to every one of them, and the approval must hold exactly these servers. When one cannot be used, the VPN has no DNS and says why; nothing falls back to the gateway's servers. The status keeps what the gateway sent and lists the user's servers apart. | Some gateways send servers that do not know all names. A silent fall back would ask servers that the user has ruled out. | Slice of M4, same extension version and protocol as the added names. A change of the servers needs a new approval, and until then this VPN has no DNS at all, unlike an added name. IPv6 servers are refused, because VPN DNS is published for IPv4 servers only. | Lead and peer reviewer |
| 2026-12-31 | Once a user has decided about a VPN in the app, only that counts for this user and profile, whichever way it went; an administrator's grant counts only before. Taking back is written down like a yes, never only deleted, and ends names in place that rest on either kind. A yes that covers all names in place takes over from a grant without touching them. A yes counts only for the question that the helper last showed to the app that started the connection, at most ten minutes after the app read it, never during a reconnect, and never after the user took back meanwhile. | An approval that was taken back must not return with a renewed or restored grant, and a late answer must not approve something the user did not see. | Protocol 0x7F0C. The status carries only the question's digest; the names come with a request of their own, because a full status is close to the frame limit. The helper keeps at most 256 decisions per user and drops none. No name is put in place under a running connection; that is a later step. | Lead and peer reviewer |
| 2026-12-31 | One yes in the app holds for all servers and keys that the profile lists at that moment, and the question shows them all. A server with the same names and DNS servers asks nothing; one with others asks once, and the answers stay side by side, at most eight. A server or key added later asks again; one that was removed loses the yes at the next connect that the helper can write down. | A profile with a second server would otherwise ask at every change between the two. | Protocol 0x7F0C, not in any build yet. A yes given at one server also counts at another that the user has seen only as an address: it needs one of the profile's keys and exactly the same names and DNS servers there. The helper knows the list only from the app, and only at a connect: a server or key that is removed and put back keeps its yes when there was no connect in between, or when the helper could not write the shorter list down at that connect. A gateway that sends the client on to a port the profile does not list is asked for alone, with the key it showed, and that answer stays beside the one for the listed servers. The list has room for 16 servers, 4 keys and 1,280 bytes of host names, so that the largest start request fits its frame; a profile above that is asked for each server alone, and there a removed server keeps its yes until the user takes it back. An administrator's grant stays bound to one server and key, and has no effect for a profile about which the user decided in the app; its command then says so and fails. An older helper does not know the decisions in the app, so going back needs a check that no grant brings names back. | User's rule of asking once per VPN; design by lead and peer reviewer |
| 2026-12-31 | The report about other programs' routes names only a route for exactly the same range as one of the VPN's. A narrower route of another program is explained in the guide, not reported. | A Mac can have many narrower routes for ordinary reasons, and a long list would hide the one that matters. | Part of M7. Nothing of another program is changed. | User, recommended by lead and peer reviewer |
| 2026-12-31 | The app asks for the approval of a VPN's names and DNS servers itself, once per VPN. It shows every server and name, the gateway's and the user's apart, and the user confirms to macOS, with Touch ID, the Mac password or another way macOS offers, before the app sends the yes. The helper keeps it in a root-owned file, bound to one exact proposal that it wrote itself, to the user and to the profile. It has no end date: it holds until something changes or the user takes it back. The command line tool can never answer it. An approval from before stays in use until its own end date, and the app offers the new question meanwhile. Names that are not in use yet come with the next connection. | The administrator command and its 30 days do not suit people who install the app. Touch ID or the password shows that a person is at the Mac; the helper cannot check that itself and trusts the signed app. | Protocol 0x7F0C. Replaces the pilot's limit to two profiles and its 30 days for approvals given in the app. A root user, code inside the signed app and a restored backup of the helper's folder stay outside what this protects against. Deleting a profile takes its approval back and stays open until that is done, except where no helper is registered. Known limit: a profile deleted then, and brought back from the app's own backup after the helper is installed again, has its old approval for exactly the same settings. | User |
| 2026-12-31 | The short moment at a connect or a drop in which a VPN's name can go to the normal DNS server is accepted for everybody. The guide says so, and the app never says "protected". | Closing it needs a way to hold back lookups that this design does not have. | Extends the pilot's acceptance to all users. The two protected labels stay unavailable. | User |
| 2026-12-31 | GlobalProtect runs over TLS only, for everybody. | When ESP does not come up, the library opens the HTTPS tunnel once without a retry, and one failure there ends the session. Over TLS alone a broken stream takes the reconnect that tries again. | A working ESP tunnel was never shown here, and what TLS alone costs in speed was not measured. | User |
| 2026-12-31 | Measurement 1 is closed without the case with the network off. That case is not proven. | The user skips tests that need the network off. | Nothing may be claimed about publishing while offline. | User |
| 2026-12-31 | A reconnect that brings another list of routes ends the VPN (network failure `changed`). When only the DNS part changed, the VPN stays up and names already in place are withdrawn. | The installed routes were judged against the local networks, the ranges the user leaves out, the protection routes and the other VPN. A changed list needs all of that again, and a new connection does it on the one path that is tested. Changing single routes under a running VPN would add a second path that can leave traffic outside the tunnel. | The user has to connect again and may have to sign in again. How often real gateways do this is not known; if it happens in daily use, the decision is looked at again. Replaces "is diffed" in M5's acceptance | Lead |

## Modules and seams

### Network policy (VPNCore, ProfileStore)

- `NetworkPolicy` in `networkPolicyExtension`. Extension schema version 1 holds only the first slice of M4: `routes.exclude: [IPPrefix]` (1 to 64), the ranges the user leaves out of this VPN. Ranges that touch link-local, multicast or broadcast addresses, and so default routes, are refused: the system keeps routes to them on every interface. An empty list is stored as a null extension, so a profile that never uses it keeps its file as before. Version 2 adds `routes.include: [IPPrefix]` (up to 64), the ranges the user adds, and version 3 `dns.extraDomains: [DNSDomain]` (up to 32), the names the user adds, and `dns.servers: [IPAddressLiteral]` (up to 3, IPv4), the DNS servers used in place of the gateway's. A profile is always written in the oldest version that can hold it, and an app refuses a version it does not know and leaves the file as it is.
- Planned for later slices, each with a new extension version:
  - `routes.usePushed: Bool` (default true)
  - `dns.usePushedDomains: Bool` (default true), `dns.searchDomains: [DNSDomain]` (≤ 8, default empty)
  - `routingScope: split` and `dnsScope: scoped`: reserved; only the default value is accepted. PRD #5 widens them.
- `engine.start` carries the list on route-slice sessions (protocol 0x7F08), and the helper validates it again. It is fixed for the attempt: every plan (connect, transport reconnect, takeover, DNS) subtracts it beside the gateway's excludes, and an edit applies at the next connect. A plan with left-out ranges that goes over the route cap is refused instead of dropping routes the user kept. `network.leftOutRoutes` reports the list the attempt runs with.
- Before an attempt is reported up, after a takeover and at every regular route check, the helper reads the kernel's routes and requires that no route on the attempt's tunnel, other than the tunnel's own address, touches a left-out range. Otherwise the attempt ends (`leftOutRouted`).
- A left-out range is removed from every route of that VPN, wider ones too. Its traffic then follows whatever route remains: another VPN, or the normal network. DNS servers inside it are not used, and DNS stays held when a server's neighbour address lies inside it.
- Null extension means the default policy. Unknown extension versions are refused (`schemaMismatch`), never dropped.
- Validation rejects duplicates, non-canonical prefixes, invalid domains and out-of-bound counts at decode, at edit and in the helper.

### Network planner (helper core, pure)

- Input: validated metadata, policy, the lease's interface, the local network table, the system resolvers (`State:/Network/Global/DNS`), the kernel routes to each live gateway and covered system resolver, foreign routes and resolver entries, and the ownership table of every live lease with connection order.
- Output: `NetworkPlan` per lease (tunnel routes, DNS-server host routes, resolver entry) plus the helper-wide set of protection host routes with their referencing leases; `skipped` entries each with one reason: `ownedByOtherProfile`, `localNetwork`, `requiresFullTunnel`, `specialPurpose`, `excluded`, `familyUnavailable`, `serversUnreachable`, `foreignRoute`, `unprotectable`, `tooMany`. Informational: `nested`, `foreignResolverOverlap`, `gatewayHostInOtherProfileDomain` (another profile's gateway hostname falls inside this profile's match domains).
- Order: validate and dedupe → broad check on original includes → special-range skip and subtraction → exclude subtraction → LAN → foreign routes → cross-lease ownership → protection coverage and underlying-route selection over the resulting global plan (skipping unprotectable routes) → DNS server usability on the effective global plan → domain checks and caps → per-lease and helper-wide caps.
- Deterministic for equal inputs. Never emits a default, broad or special route, or an item owned by another lease.
- Tests: table-driven unit tests in `ZeoVPNHelperCoreTests` for both families and every reason, including the worst case (64 includes × 64 excludes plus pushed lists) within the work bound and a wall-time bound.

### Network actor (helper)

- One serial executor owns the ownership table, the applier, the resolver store session, monitor callbacks and every SystemConfiguration object (not `Sendable`).
- Lock order: network actor → coordinator lock (journal writes only); never the reverse.
- `EngineSupervisor.runEventStream` hands the `.up` metadata to the actor after host addresses and waits a bounded time (10 s) for the first apply. `markUp` happens only after the apply commits; a timeout or failure ends the attempt with `networkApplyFailed`.
- Every unit of work carries its attempt ID. When an attempt ends (timeout, stop, exit), the actor drops its queued work, rolls back anything it applied, and refuses later work for that attempt, so nothing is installed after the engine has ended.
- Queue bound: at most one pending reconcile per lease plus one global re-plan; newer triggers coalesce into the pending one.

### Network applier (helper)

- `RouteTable` seam (get, add, change, delete, dump) on a routing-socket client in C beside `interface.c`; replies filtered by `rtm_pid` and `rtm_seq`; dumps bounded (fail closed beyond the bound).
- `ResolverStore` seam (add temporary, verify, remove, list by prefix) on SystemConfiguration in Swift. One long-lived store session bound to the actor's queue. Before removal the stored value is compared with what the helper wrote; a value updated by another session is left and reported.
- Both injected through `EngineEnvironment`, with fakes beside the existing engine doubles. `ZeoVPNHelperCore` links SystemConfiguration (`Package.swift` `linkedFramework`, carried into Xcode through the package product).
- Transaction per apply or reconcile: journal intent (protection routes and resolver key) → protection routes → tunnel routes → resolver entry → journal commit. Rollback reverses completed steps. Removal is the reverse order and idempotent.
- Deletion of a protection route: `RTM_GET` then `RTM_DELETE`, only when destination, mask, gateway, interface, scope and `RTF_PROTO1` all match the journal. `RTF_PROTO1` is a marker, never proof. The race between get and delete is documented like PRD #3's PID re-check.
- `EEXIST` on a tunnel route add becomes `foreignRoute` skipped; the existing route is never touched. `EEXIST` on a protection route add means a foreign host route already exists: it is reused without ownership (as in the underlying-route rule) and the intent is cleared.
- Ownership evidence: matching fields plus `RTF_PROTO1` never prove exclusive creation. A protection route is deleted only when its journal record is in phase `applied` and every field verifies. A record still in phase `intent` (crash after intent, before the outcome was journaled) is ambiguous: the route, if present, is left, and reported in diagnostics and the troubleshooting guide.
- Resolver ownership: the journal stores a digest of the value the helper wrote. Removal, including startup and prefix sweeps, deletes a key only when its current value matches that digest; a key with the helper's prefix that is unjournaled or changed by another session is preserved and reported.
- A configd restart (store session invalidated) re-adds nothing: the names are withdrawn, and when the split routes are gone too, the attempt ends as `routesLost` (decision of 2026-12-28).
- Source-scan rule (`RepositorySourceScanTests`): only the applier files may reference `RTM_ADD`, `RTM_DELETE`, `RTM_CHANGE`, `SCDynamicStoreSetValue`, `SCDynamicStoreAddTemporaryValue`, `SCDynamicStoreRemoveValue`; `State:/Network/Global/` writes are banned everywhere, and `Setup:` keys too, except in the one file that reads them for the check of the tunnel's own address.

### Lease journal v3 and recovery (helper)

- Each engine record gains `network`: protection routes (destination, prefix length, gateway, interface, scope, kind) with their phase (`intent`, `applied`), and the resolver key with the digest of its value. Readable versions {1, 2, 3}; explicit key allowlists. The `LeaseJournal.swift` comment on not storing hosts is updated.
- Route-slice builds (2026-11-27, M2 step 1): the route-only journal is written as v5 while any engine record exists, read from {1, 2, 3, 5}, and v2 once no engine record remains. v4 stays the offline resolver prototype. Pre-M2 route-slice helpers read only up to v3 and normal helpers only up to v2, so both refuse a v5 journal. Protection-route keys are unique across the whole journal, and a shared protection moves between engines only by one atomic transfer write. The final journal version for the frozen M1b contract is decided with it.
- Size: 128 leases with at most (3 servers + 1 gateway + system resolvers ≤ 8) protection references each, plus tombstones; a test fills the journal at the worst case and asserts it stays under 1 MiB.
- Startup order, all before `listener.resume()`: (1) tear down journaled engines and wait, bounded by the existing teardown deadline, until each runner is reaped and its interface is gone, so its tunnel routes are gone; (2) remove resolver keys that verify against their digest; (3) delete protection routes that verify as ours, only after step 1, so gateway traffic never loops into a still-routed tunnel. If step 1 misses its deadline, the helper keeps those leases' protection routes, enters the existing degraded mode, and reports them.
- Degraded journal: no record can be trusted, so nothing is deleted on ownership grounds. Resolver keys with the helper's prefix are reported (temporary values already vanished with the crashed session); protection routes are left and reported, and the troubleshooting guide gives the manual removal.

### Network monitor (helper)

As built (2026-12-31); the first design had listeners for routing-socket and dynamic-store events instead.

- The helper listens to no such events. While a VPN is connected, it reads that VPN's split routes and the Mac's local networks every 5 s, inside the network section, so that no takeover, release or reconnect overlaps a read. The checks pause during a transport reconnect.
- A route is taken out when a new local network holds its whole range, that network is private and of ordinary size (IPv4 /16 or smaller, IPv6 /64 or smaller), and the VPN's DNS servers do not need the route. Otherwise the route stays and the overlap is reported. When the network is gone, the helper plans again and tries to add the route. That can fail and is then tried again; a range that another VPN has by then stays with that VPN until its release.
- Any other split route of the VPN that is gone or replaced ends it, and so do two unreadable reads in a row. Nothing is repaired. The host route of a DNS server is not a split route: losing only that withdraws DNS, see the next point.
- A VPN with DNS in place has its approval, resolver entry, guards and host routes checked again every 15 s. A failed check withdraws its DNS and keeps the VPN up.
- The helper has no sleep or wake hook. The app has one, and it also watches whether there is a network.
- Every look, also during a transport reconnect, compares the protection routes of all VPNs with the way out the Mac has now (written 2026-12-31, not run on a real change of network). A standing one is changed in place to the new router. One that went with the old network is added again. A new system resolver gets its route before the route of one that is no longer used is deleted. Without a single usable next hop nothing is written, and the next look decides again. Another program's route at the address is left alone.
- A write that is proven not to have happened is tried again at the next look. One whose result is not known ends the VPNs that need that route, as `routesUnverified`. The same happens when the kernel routes a protected address into a tunnel at two looks of the same VPN although the Mac has another way to it, whatever the cause. A route scoped to an interface is no such way: a protection route cannot use it, and that the VPN's own connection does not use it either is assumed, not measured yet. No answer from the kernel counts the same. The host route that the helper added for a VPN's own DNS server is meant and does not count. Without any other way the VPNs stay: nothing of theirs gets out either.
- Known limits: when the address lies inside the new local network, a route that still stands is not changed, because a change of the gateway's kind is not proven in place; that VPN may then have to end. The same holds from one local network to another that both hold the address: if macOS keeps the old route, a DNS server of the Mac is asked on the old interface until the VPN disconnects. IPv6 routes are not changed in place either. Between the loss of a protection route and the next look, up to 5 s (10 s when it cannot be put back and the VPN ends), its address can be routed into a tunnel. Whether macOS removes the route when a network goes is measured by the root case `network-router-change` (not yet run). After a delete or change whose result is not known, no protection is followed until the VPN that holds its record is disconnected. Another program's tunnel counts as a way out, as it does at a connect. When a gateway itself pushes the host route of its DNS server and the Mac later uses the same DNS server, that VPN ends.

### Wire (PrivilegedIPC, codec, HelperClient)

- Protocol v3: `engine.start` gains `networkPolicy`. Budget at the policy maximum (64 + 64 IPv6 prefixes, 32 + 8 maximal domains, 3 servers): about 16.5 KB and under 220 nodes. With PRD #3's `engine.start` content (about 47 KB at its maximum) the total is about 63 KB of the 65,536-byte frame and under 260 nodes. M1b's golden test pins the maximal request; if the measured margin is under 2 KB, M1b lowers `dns.extraDomains` to 16 and records it.
- `engine.status` gains `network`: `{ state: pending | applied | partial | failed, installedRouteCount, protectionRouteCount, resolver: { servers ≤ 3, matchDomainCount, searchDomainCount } | null, skipped ≤ 32 of { item, reason }, skippedOverflow }`. Budget: under 140 nodes and 10 KB, within the 1,024-node limit alongside PRD #3's 360-node metadata and diagnostics. Golden test at the maximum.
- New failure causes: `networkApplyFailed`, `networkPolicyTooLarge`.

### Runtime and app

- `RuntimeConnectionDetails` gains the network report and a health value. `ProfileRuntimeState` is unchanged.
- Health probe (app, unprivileged): while connected and not reconnecting, and not within 30 s after wake, every 30 s a UDP query for the SOA of the profile's first match domain to each usable server, sent directly (not through the system resolver, whose cache hides a dead server). Only the header is validated (matching ID, QR bit, ≤ 512 bytes); any response code counts as alive. 90 s of silence from every server sets Degraded; any answer clears it.
- Rescue of a frozen VPN (written with M6, on a branch): Degraded, no packet received on the tunnel interface for 3 minutes, and a DNS server of the VPN that has answered at least once in this connection (one before a reconnect counts; after the VPN got other servers or another name is asked for, that question must be answered first), makes the app ask the helper once (`engine.reconnect`, route-slice sessions only, at most one in 150 s for each engine) to reconnect with the session it has. The rescue counts as used only when the runner reports that it carried out this request (`requestedReconnects` in the status); a refused, late or lost request, or a repair by the engine itself, does not count: the request is made again after another 3 minutes and never ends the VPN. A round in which not every server could be asked counts for nothing. When something arrives again after the rescue, a notification says so. If, after it, neither a DNS answer nor a packet arrives in another 3 minutes, and something other than the app's own questions was sent into the tunnel at least 90 seconds ago, the VPN ends with a cause of its own (`stoppedPassingData`), which automatic reconnect treats like a lost connection. Servers that never answered give the warning only, so an idle VPN is not ended because of them. An idle VPN whose servers answered before and are then down, or whose questions a filter on this Mac begins to swallow, is reconnected once and then only warned about. What remains open: any program that sends into the tunnel in vain counts as use, also in the background, for example a lookup of one of the VPN's names while its DNS servers are down. The app's own questions can be counted late, for example when a filter on this Mac holds them back; up to 20 rounds of them (about ten minutes) are allowed for after an answer, and older ones can still be taken for use. Packets that wait because the VPN's program does not read are not counted, so a VPN frozen that way can keep the warning instead of being ended. Not counted while connecting, reconnecting, within 30 s after wake, without a network, or while the server's own route is out. Counting starts again only after an answer or a packet. A profile without a usable DNS server has no such check, and its details say so. Shown against the stand-in gateway only: whether a real gateway takes the same sign-in at that moment stays open until it happens.
- Rescue inside a reconnect (runner; written 2026-12-31, on a branch, shown against the stand-in gateway only): a reconnect that is not confirmed within the stall limit is left and tried once more with the same cookie, under the same pin check; a second silence ends the VPN as before. A reconnect that the app asked for has the same second try of its own. It covers GlobalProtect over TLS and AnyConnect. Not covered: the periodic HIP check of GlobalProtect, whose end the library does not report. Not shown: that a real gateway accepts the cookie at that moment, and that an AnyConnect tunnel over TLS goes on after a real DTLS failure.
- Details view: "Applied" and "Skipped" with reasons, the resolver and Degraded. Profile editor: a network section for the policy.

### Resource bounds (untrusted input)

Inputs: engine metadata from a gateway (bounded by PRD #3) and policy from the user's profile file (bounded above, re-validated in the helper). Planner work ≤ 4,096 intermediate prefixes; output ≤ 512 routes, 64 domains, 3 servers per lease and 2,048 routes helper-wide; at most 128 active leases; at most 8 system resolvers considered; reconcile queue coalesced to one pending item per lease plus one global. Routing-socket dumps and replies bounded; monitor events debounced; all work on the network actor, never under the router lock. Nothing is removed from the system unless it verifies against what the helper wrote.

## Security model

- No process is executed to change routes or DNS (spawn ban unchanged); the new source-scan rule confines route and dynamic-store writes to the applier and bans global and setup writes.
- A hostile gateway can install only split routes within the broad, special-purpose, LAN, protection and cap rules on its own interface, and resolver entries for its own non-special domains. It cannot remove another profile's entries, capture the system resolvers, or install a default route. Everything it caused is visible in the details view.
- The gateway also chooses the tunnel's own address. The helper refuses one that is a DNS server or a router of this Mac (`invalidMetadata`), in every build, before it sets the address. It takes both from one snapshot of the system configuration: the global entries, the active network services, and the DNS entries of other programs. If an entry in use cannot be read, the engine ends (`interfaceUnavailable`) and its diagnostics name the kind of entry. Not covered: other devices in the local network; a DNS server or router that appears after the tunnel is up, since a reconnect keeps the address without a new check; the servers behind a local DNS forwarder; and DNS set by a configuration profile or by another app's network extension.
- Resolver keys, journal records and route marks carry no profile names or hostnames.

## External facts

Resolved:

- `SCDynamicStoreAddTemporaryValue` adds a key only if absent and removes it when the creating session closes, unless another session updated it (SDK `SCDynamicStore.h`; Apple documentation).
- `SupplementalMatchDomains`, `SupplementalMatchOrders`, `SearchOrder` and `OverridePrimary` are public schema keys (SDK `SCSchemaDefinitions.h`). Apple's configd `IPMonitor/dns-configuration.c` treats an empty match-domain string as a supplemental default.
- `RTF_PROTO1` (0x8000), `RTF_IFSCOPE`, `RTF_REJECT` and `RTF_BLACKHOLE` are defined in `net/route.h`. An `RTF_IFSCOPE` route is used only for lookups scoped to that interface.
- The kernel refuses a scoped route on an address-less tunnel interface (PRD #3 M9 A20).
- The OpenConnect runner resolves the gateway only through `openconnect_override_getaddrinfo` with the pinned numeric address (`TunnelSession.swift`), so reconnects never resolve the hostname.
- The common OpenConnect connect script on macOS writes `State:/Network/Service/<tunnel>/DNS` and `.../IPv4` and, in split mode, `SupplementalMatchDomains`; in other modes it also edits the primary service's DNS, which this PRD does not do.

Measured in M1a's spike (a full root-lane run or independently restored selected batches), results recorded here before M1b's contracts freeze:

1. Whether a `DNS` entity alone produces a supplemental resolver, or a minimal `IPv4` entity is required. If required, it carries no `Router` and no `OverridePrimary`, is journaled and removed with the DNS entity, and the spike confirms IPMonitor adds no route for it and never makes it primary, including with no physical network.
2. Resolver behaviour for a supplemental domain whose servers are unreachable, observed at the query destination (packet capture on the physical interface), not only through `scutil --dns`: system API lookups, timeout versus server failure versus "no such host", cached results, UDP and TCP. Expected before measuring: no query leaves through the physical interface. Observed (Run 2): the tested unguarded route withdrawal let matching queries onto the physical path; the lifetime path-confinement and loopback-guard decisions in the decision log are the response.
3. Whether supplemental match domains enter the search list when `SearchDomains` is absent; whether `InterfaceName` in the DNS entity scopes queries (default: omit it); which resolver wins for nested domains and how `SupplementalMatchOrders` breaks ties. Lane result (Run B, 2026-12-01): with the undocumented `SupplementalMatchDomainsNoSearch` key set, `scutil --dns` showed no match-domain search entry and short names were not expanded (the fixture received no query), but the absolute-name match controls through `getaddrinfo`, `dscacheutil` and `multiResolver` were inconclusive: each returned `firstAnswer` from the fixture and logged one non-nonce DDR SVCB query that the fixture rejected as `underscoreLabel` and counted as a critical reject. Why that reject counted as critical, and whether a clean rerun validates suppression, are uninvestigated, so suppression is not established; the key stays outside the product contract.
4. Whether a cached "no such host" for a matched name survives installing the resolver entry.
5. Whether a root daemon needs any entitlement to write `State:` keys, and whether a same-session `SetValue` keeps a temporary key temporary (fallback: remove then add).
6. That interface routes are purged when the tunnel interface detaches, including after the helper is killed.
7. Kernel behaviour when a roam brings a LAN equal to an installed tunnel prefix, and whether the connected route returns after the helper removes its route.
8. For PRD #5: which minimal entry makes a resolver the default without changing the default route or primary interface. Candidates: an entry with an empty-string match domain and a `SupplementalMatchOrders`/`SearchOrder` ahead of physical services; an entry with no match domains and a lower `SearchOrder`; an `IPv4` entity with `OverridePrimary`.
9. Whether `InterfaceName` in the product-shaped resolver entry keeps match-domain queries off the physical path when the server route is withdrawn or the tunnel detaches (UDP, against an unscoped leak control in the same case), plus descriptive publisher-close and key-handover observations.

**Measured partial results, 2026-10-17:** The user-operated first root batch at
`f5eba78`, on macOS build `25G229`, recorded measurement 5:
`sameSessionReplacement` → `keyRemoved`; `otherSessionReplacement` →
`keyPersisted` in both primary and `writerClosed` variants. The case verifies
the replacement value, then closes the owning session, then observes the key:
`keyRemoved` shows that a same-session `SetValue` replacement left the key
temporary, so closing its session removed it. It does not show that `SetValue`
itself removes or re-creates the key. For another session's replacement the key
remained after the original owner closed and again after the replacing session
closed, the documented different-session ownership boundary on this build; the successful
entitlement-free root writes answer the privilege question for this build only.
`normalDetach` failed in the parent with `LaneMessageError.truncated` before a
measurement result. Per-case cleanup passed, as did independent overall
verification (`manifest-resources-absent-and-baseline-restored`). No measurement 6
result was established in that run; tunnel-route purge stayed unconfirmed
until the runs below.

**Measurement 6, 2026-10-30 and 2026-11-19:** `normalDetach` at `5b59f90`
(build `25G229`) and `helperKill` at `894069a` (build `26B131`) each observed
`routePurged` for IPv4 and IPv6 host and network routes, with an unchanged
resolver baseline and passing independent verification. This confirms the
tunnel-route ownership decision. Run 1 repeated `normalDetach` on `26B131`
at `8b78527`.

**Measurements 1-5 and 7, 2026-11-19 to 2026-11-20:** recorded in the run
sections "Run 1 on the current build", "Run 1c", "Run 2" and "Measurement 7"
below, at `8b78527`, `3b3a8a1` and `e75ec4b` on build `26B131`. The offline
half of measurement 1 has not run (skipped by the user on 2026-12-01, closed
as not proven on 2026-12-31).
Measurement 8 is recorded below from Run A (2026-12-01). Measurements
9-17 are recorded in `docs/network-measurement-spike.md`.

**Measurement 8, 2026-12-01 (Run A):** The user ran the `empty-default` and
`unmatched-default` batches on macOS build `26B131` in one session (log
`session-A-20261201-193655`); the log does not name the commit. The offline
phase was skipped at its prompt, so `dnsOnlyOffline` and `dnsWithIPv4Offline`
emitted `notRun`. The session ended `owned-state-and-resolver-baseline-restored`
and the independent overall verification passed
(`manifest-resources-absent-and-baseline-restored`). Four earlier invocations
that evening produced no measurement record: two were interrupted at the
plain-DNS preflight prompt (owned-resource cleanup complete), and two stopped
with a baseline failure at entry after the offline phase was chosen.

Both candidates published the same minimal `IPv4` entity on the fixture tunnel
(one host address, no `Router`, no `OverridePrimary`) and a `DNS` entity
pointing at the first fixture server with `SearchOrder` 1. `emptyMatchDefault`
adds `SupplementalMatchDomains` `[""]` with `SupplementalMatchOrders` `[1]`;
`unmatchedDefault` carries no match domains. Each API ran in its own window,
one five-second lookup of a fresh name outside every match domain. All 40
records are `observed`; none is inconclusive. Capture counts show no dropped
or uninspectable packets, no interface-set change, no TCP SYNs and no critical
fixture rejects. In every window the primary service and the default routes
were unchanged after publication, the session resolver baseline was unchanged,
and the publication rows (default rows and rows on the fixture tunnel) read
`routesChanged`, as measurement 1's `IPv4` variants did.

| Case | `scutil --dns` | getaddrinfo | dscacheutil | multiResolver | bindBypass |
|---|---|---|---|---|---|
| `emptyMatchDefault` | `resolverPresent` in all four windows | `firstAnswer` (1 fixture receipt) | `firstAnswer` (2) | `firstAnswer` (1) | `firstAnswer` (1) |
| `unmatchedDefault` | `resolverAbsent` in all four windows | `noSuchHost` (0 receipts) | `noAnswer` (0) | `noAnswer` (0) | `noSuchHost` (0) |

- `emptyMatchDefault`: every API reached the fixture and got its answer, with
  no query for the looked-up name on the physical path. The `getaddrinfo`
  window also saw one unrelated physical UDP query, not for the looked-up name.
- `unmatchedDefault`: no resolver with the fixture server appeared within the
  publication poll (about two seconds), the fixture received nothing, and each
  API's queries for the name left by the physical path (two control queries for
  `getaddrinfo` and `dscacheutil`, one for `multiResolver` and `bindBypass`),
  ending without an address.
- `OverridePrimary` was not executed; its exclusion stays `inferred`, since it
  would make the entry primary.

Consequence for PRD #5's default resolver: on this build and host, an
empty-string match domain with order 1, published beside the minimal `IPv4`
entity, appeared in `scutil --dns`, and all four lookup methods received
fixture answers for an unrelated name, without changing the primary service
or the default routes. That supports it as the candidate. The `bindBypass`
result is descriptive only: `res_query` reached the fixture in Run A, unlike
the scoped entry in measurement 9, and which resolver-selection mechanism it
used remains open. The entry with no match domains was not rendered as a resolver and
was not used in this run, so it is not supported; one five-second window per
API does not establish that it never takes effect. The evidence is
insufficient for: a `DNS` entity alone without the `IPv4` entity, other order
values, coexistence with physical-service and other supplemental or scoped
resolvers, TCP, IPv6 servers, an unreachable default server (fallback to or
leak onto the physical path), the offline state, network changes, sleep and
wake, repeated runs and other macOS builds.

If a measurement contradicts a decision above, the lead and buddy amend the decision before the contracts freeze.

## Testing decisions

- Planner and policy: pure table-driven unit tests, every skip reason, both families, IPv4-only, IPv6-only and dual-stack metadata; enclosing special ranges (`169.0.0.0/8`); a server inside another profile's nested prefix; identical DNS host routes from two leases; underlying-route selection on first apply, after roam with a stale protection route present, for an on-link gateway, and with an existing foreign host route; the system-resolver limit.
- Applier, journal, recovery and actor: helper core tests with fakes; crash points between each journal phase, including an ambiguous `intent` record; protection-route `EEXIST`; sweeps preserving a key changed by another session; route replacement and temporary-key replacement failures; configd restart; attempt cancellation dropping queued work after a timeout; startup ordering with a runner that misses its teardown deadline.
- Wire: golden tests for maximal `engine.start` and `engine.status`; negotiation tests updated for v3 and v2 refusal.
- Privileged lane (root, outside `task gate`): documentation prefixes and `.test` domains only; baselines compared on helper-marked entries; a lane harness answers DNS on a tunnel descriptor it owns. Cases: `network-apply-remove`, `network-two-profiles`, `network-takeover`, `network-crash-recovery`, `network-lan-precedence`, `network-protection-routes`, `network-resolver-silent`, `network-ipv6`. Results are recorded separately from CI gates; manual roam and sleep results are recorded separately from lane results.
- UI: details and editor views in `ZeoVPNBarUITests`, with accessibility identifiers.
- Live: a user-owned `acceptance` issue with the two-profile, roam, sleep and migration checklist. That issue is [#149](https://github.com/vtmocanu/zeo-vpn-bar/issues/149), section "Routes and DNS with real VPNs" (2027-01-01); no second one is filed.

## Milestones

| # | Milestone | Blocked by | Acceptance |
|---|---|---|---|
| M1a | [x] (closed 2026-12-31, offline half of measurement 1 not proven) **Measurement spike.** A root-lane spike harness (documentation prefixes, `.test` domains, marker-filtered baselines) runs measurements 1-8; results recorded under External facts; every contradicted decision amended in the decision table and log before M1b | none | Results 1-8 recorded with method and macOS version; routes and `scutil --dns` back to baseline after the session; `task gate` passes |
| M1b | [ ] **Contracts and one profile's routes.** Contracts frozen (full `NetworkPolicy` value and grammar, plan and skip reasons, `engine.status.network`, failure causes, health detail, journal v3, protocol v3, source-scan rule); network actor; routing-socket client; single-profile plan (pushed includes, broad and special-range rules, LAN precedence, family checks, protection routes for its own gateway and every covered system resolver, with underlying-route selection); journal and startup recovery; details view shows applied and skipped routes; docs | M1a | One profile's routes apply and are removed on disconnect and helper kill (`network-apply-remove`, `network-crash-recovery`); maximal wire goldens; v2 helper refused; `task gate` passes |
| M2 | [ ] **Several profiles at once.** Cross-lease ownership with takeover on release; protection routes for every live gateway covered by any lease, shared by reference count, with `RTM_CHANGE`; pushed excludes by subtraction; foreign-route skips | M1b | Acceptance examples 3 (routes), 4 and 5; `network-two-profiles`, `network-takeover`, `network-protection-routes` |
| M3 | [ ] **Scoped DNS.** Resolver store, temporary values, prefix sweep, and nothing re-added after a configd restart (decision of 2026-12-28); match domains, special-domain skips, domain ownership and takeover; DNS server usability and host routes; resolver shown in details | M2 | Acceptance examples 1, 2 and 3 (domains: a name goes to the other profile at its next connect, decision of 2026-12-31); `scutil --dns` returns to baseline after disconnect and helper kill; after the production readiness criterion is met, no query for a matched name leaves the physical interface while the resolver is installed; before it, the disclosed initial-publication interval (decision log, 2026-11-25) applies. The fixed 10 s starts failure handling when readiness is missed; it neither bounds physical exposure nor guarantees a confirmed withdrawal by then, so withdrawal stays verified and guards stay installed until it is confirmed |
| M4 | [ ] **Editable network policy.** Persistence, validation, editor section; downgrade refusal for unknown extension versions. First slice: the user can leave out reported routes, per VPN. The app has no export or import of profiles; one that comes must carry the policy, and never an approval | M3 | Include, exclude, extra domains, server override and search domains each change the applied plan as specified; round trip and bounds tests; the search domains also meet "Search domains" below |
| M5 | [ ] **Stays correct across change.** Network monitor; reconcile on roam, LAN renumbering, a LAN appearing under an installed route (LAN prefixes derived from assigned addresses and masks), route deletion by others and transport reconnect metadata changes; protection route re-pointing | M3 | Simulated primary change re-points protection routes and re-evaluates LAN precedence; a changed list of pushed routes on reconnect ends the attempt (decision of 2026-12-31), a change of the DNS part alone does not; a complete read that proves one of the attempt's own split routes gone or replaced ends the attempt as `routesLost`, and nothing is put back, except for a route given up to a new local network; losing only the host route of a DNS server withdraws DNS and keeps the tunnel (decision of 2026-12-28); when a new LAN prefix contains an installed, more specific tunnel prefix, reconcile withdraws that tunnel route and verifies LAN route selection for an address the tunnel route captured beforehand (on the IPv4 fixture; real-interface validation stays open); when a new LAN prefix equals an installed tunnel prefix, reconcile withdraws the verified owned tunnel route, does not reinstall it while that LAN assignment stays active, and verifies the connected route and LAN selection return; if they do not, the profile shows **LAN recovery incomplete** with a suggestion to reconnect the interface, and the helper never reassigns addresses or adds interface routes (on the IPv4 fixture; real-interface validation and the reconnect suggestion's effectiveness stay open); a prefix equal to a LAN present at install time is skipped before install; manual roam and sleep results recorded |
| M6 | [ ] **Health.** App probe and Degraded detail; rescue of a frozen VPN | M3 | Acceptance example 6 with the lane DNS harness; probe paused while connecting, reconnecting and after wake; one rescue per freeze, none while data arrives, and an end with a clear message when it does not help |
| M7 | [ ] **Replacing an external DNS setup.** Diagnostics report foreign resolver entries, routes and a global DNS override pointing at a local forwarder that overlap a profile; a migration and rollback guide in `docs/` with neutral examples; troubleshooting entry for unprovable protection routes; the `acceptance` issue filed | M3 | A foreign supplemental resolver for a profile's domain is reported, not modified; the guide covers stopping a forwarder and resolver-rewriting scripts, verifying with `scutil --dns` and `netstat -rn`, and rolling back |

**Progress recorded on 2026-12-01 and 2026-12-02; no milestone is closed.**
From the combined session's logs (Runs A to C), the live app check, the
offline M3 work and the 2026-12-02 Run C:

- **M1a:** Run A exercised both measurement 8 batches (`empty-default`,
  `unmatched-default`) under `getaddrinfo`, `dscacheutil`, `multiResolver`
  and `bindBypass`, with the owned state and resolver baseline restored.
  The offline-publication half of measurement 1 stays open (skipped by the
  user); measurement 8's results are recorded under External facts.
- **M1b, route-slice coverage only:** Run C passed `network-apply-remove` and
  `network-apply-remove-ipv6`, `network-crash-recovery` and
  `network-crash-recovery-ipv6`, and `network-lan-precedence`. M1b stays open:
  it still needs the full `NetworkPolicy`, journal and IPC contract freeze.
- **M2, route-slice coverage only:** Run C passed `network-two-profiles`
  (concurrent routes, independent disconnect), `network-takeover`,
  `network-protection-routes` (a shared resolver protection installed once,
  transferred on release, removed last) and `network-repoint-readback`. The
  live app passed IPv4 two-profile coexistence and cleanup at `bc4b2df`. M2
  stays open behind M1b.
- **M2, live re-point (2026-12-02, Run C at `daa2ece`, lane exit 0):** every
  route-slice case passed again, and `network-protection-repoint` passed: on
  owned feth interfaces, a shared IPv4 resolver protection was re-pointed in
  place when the second profile connected (the first profile kept holding
  the record), then transferred to the second profile and re-pointed when the
  first left; the journal entry matched exactly at each step, the row was
  removed last, and the feths, journal (schema 2), defaults and marked rows
  were restored. The sampler saw exactly one row with an allowed old or new
  identity in every dump, with no read error: 643 dumps before and 1 after
  the connect, 93 before and 1 after the release. Caveat: every sampled
  dump contained exactly one allowed row; gaps between dumps and a sustained
  hold after either move remain unverified (the after side of each window
  is a single dump).
- **M3, offline only (2026-12-02, `ceb7abf`):** `ResolverLifecycle` joins
  resolver ownership, the loopback reject `/31` guards and the readiness
  checkpoint into one state machine for one scoped resolver per attempt:
  guards installed with intent and applied records and an exact readback,
  every guard re-read after the resolver intent commit and before the add,
  measurement 17's separated two-pass readiness within the fixed 10 s from
  the add's return, a bounded withdrawal (checks at 0, 2.5 and 5 s with at
  most one delete) that keeps the record and blocks republication while
  removal is unconfirmed, and labels capped at **DNS configured**. Unit tests
  only. M3 stays open: the lifecycle is not wired into the helper, there is
  no production store session or guard table, publisher activation stays
  held, and deriving the `/31` guards per server is deferred (callers supply
  them).

**Approved sequencing exception (2026-11-19): route-only slice before M1a closes.**
The user approved starting a one-profile route-only slice while M1a's DNS
measurements continue. It may implement:

- the routing-socket client and route applier, and the network actor with
  attempt cancellation, rollback and apply-before-`markUp` ordering;
- the single-profile plan for pushed includes with the broad, special-range,
  family and local-network skips (local subnets from eligible interface
  addresses and netmasks, not from connected-route presence; equal, narrower
  and supernet prefixes and bridges tested);
- protection host routes for the profile's gateway and covered system
  resolvers with underlying-route selection, journaled with startup recovery;
- the applied and skipped routes in the connection details view, and a
  supervised app routing acceptance run.

It must not publish resolver entries, add DNS-server host routes, probe DNS
health or freeze the DNS parts of `NetworkPolicy`, journal v3, protocol v3 or
`engine.status.network`. A profile whose metadata or policy requests DNS shows
that DNS was not applied in this build; the slice never reports the full policy
as applied.

Gates are unchanged otherwise: the full M1b contract freeze and M3 wait for
measurements 1 (offline) and 2-4 with any contradiction resolved; M5's LAN
recovery and roam acceptance also wait for measurement 7's prevention and
recovery design (measurement 7b recorded 2026-12-02). For PRD #5's
default resolver, Run A (measurement 8, 2026-12-01) supports an empty-string
match domain published beside the minimal `IPv4` entity as the candidate on
this build and host; the validation gaps listed under External facts remain
open. Run 1 contradicts the "no search domains by
default" decision (omitted and empty `SearchDomains` both produced
`searchDomainPresent`); that decision was reopened for M3 and amended on 2026-11-27.
App tests with an installed helper and root spike runs need separate windows,
since spike preflight refuses a registered or live helper; frozen spike
products stay separate from app builds. M1a, M1b and every later milestone
remain incomplete until their stated gates pass. The lead implements and runs
tests; the peer brainstorms and reviews only.

**Approved sequencing exception (2026-11-27): M2 routing before M1a closes.**
The user widened the route-only slice to M2's routing parts: cross-lease route
ownership with takeover on release, protection routes for every live gateway
covered by any lease shared by reference count with `RTM_CHANGE`, pushed
excludes by subtraction and foreign-route skips. The work stays behind the
route-slice flag and inside the 2026-11-19 slice's limits: no resolver
publication, DNS-server host routes, DNS health probes or frozen DNS contracts.
M2 stays incomplete until its acceptance runs (`network-two-profiles`,
`network-takeover`, `network-protection-routes` and the live checks), which
are queued for one combined user session with the remaining M1a batches.

**Approved sequencing exception (2026-10-27):** while M1a's privileged runs are
deferred, pure single-lease IPv4/IPv6 prefix arithmetic may be implemented and
tested in helper core: containment, overlap and include-minus-exclude
subtraction with bounded work. This does not freeze `NetworkPolicy` or
`NetworkPlan`, start the rest of M1b, or authorize runtime integration, route/DNS
mutation, wire or persistence changes. M1a, M1b and every subsequent milestone
remain incomplete until their stated acceptance gates pass. The lead implements
and runs tests; the peer brainstorms and reviews only.

The first slice is internal pairwise arithmetic over existing canonical
`IPPrefix` values: prefix/address containment, overlap and one include minus one
exclude. Subtraction follows only the branch containing the exclusion and emits
its sibling at each bit, with at most 32 IPv4 or 128 IPv6 fragments. It does not
compose prefix lists, enforce route policy, or claim the future planner's global
4,096-prefix work budget; those remain planner work. Independent review found
no blocking correctness defect. The requested test additions cover all-pairs
full-width disjointness, a /62-through-/66 IPv6 window crossing bit 64, and
IPv4-mapped IPv6 formatter round trips. Independent integer-slot membership
checks cover all 961 include/exclude pairs in each of three 31-prefix windows,
including exact fragment counts.

Focused normal tests passed (6 test functions, 49 parameter cases). Temporarily
inverting the subtraction branch decision made six exact-output cases fail;
the correct branch was restored immediately. Final focused normal and TSan
runs both passed all 6 test functions (0.062 seconds and 0.278 seconds of test
execution respectively). The complete gate then passed for this arithmetic
slice: 1,318 tests / 155 suites normally, 14 launch-shim tests / 1 suite under
TSan, then 1,304 tests / 155 suites under TSan, with the existing known issue
unchanged. App build, verifier controls and bundle verification passed. This
completes only the approved pairwise arithmetic slice, not M1a, M1b, policy,
route installation or DNS. The named privileged-lane binary remains unchanged
at its recorded SHA-256; its earlier checkpoint was not rebuilt.

**Final pure-arithmetic follow-on (complete, 2026-10-27):** bounded prefix-list
subtraction is implemented within the same approved exception. Results remain grouped by input
include, preserving input order, duplicates and nested includes; disjointness is
per include, not across different includes. Excludes are family-separated,
canonically ordered and pruned when redundant. The caller supplies the work
limit; no planner limit or policy constant is introduced. The initial version
charged scans and sorting comparisons and passed its focused tests, but peer
review B1 identified a design mismatch with the PRD's prefix-work bound. The
lead accepted B1: disjoint 64-by-64 inputs must not cost over 8,320 units for
64 resulting prefixes. Those accounting tests were requirements for the wrong
metric, not evidence the design was acceptable.

The revised implementation caches address bytes, selects only overlapping
excludes, and traverses their sorted ranges once per include. Internal nodes
carry only byte paths; each surviving fragment is created once. Budget units
are raw input prefixes plus output fragments, checked before fragment creation.
An unchanged include costs one output; a fully excluded include costs none.
The budget is independent of exclusion order and sort implementation. Exact
controls cover /24 minus /26 at 4 units, disjoint 64-by-64 inputs at 192 units,
and a deep IPv6 case at 3,777 units, each with the preceding limit rejected.

Budget exhaustion throws a typed error, never a partial result. There is no
adjacent-fragment aggregation, skip-reason model, policy validation, persistence,
wire change or network integration. Peer review of the revised design found no
blocking findings and accepted B1's resolution pending the gate. The advisory
work-bound comment is stated per include, since duplicate/nested includes can
revisit excludes; no global linear-work claim is made.

The revised normal suite passed 16 tests / 2 suites. Temporarily disabling the
new leaf charge made four exact-threshold assertions fail; the charge was
restored immediately. Focused TSan then passed all 16 tests / 2 suites in
2.924 seconds. The complete gate passed for the corrected design: 1,328 normal
tests / 156 suites; 14 launch-shim tests / 1 suite under TSan; then 1,314 tests /
156 suites under TSan, with the existing known issue unchanged. App build,
verifier controls and bundle verification passed. This is validation of the
corrected design, not reliance on the rejected scan-based metric's earlier run.
The frozen privileged-lane binary remains unchanged at its recorded SHA-256.

The approved arithmetic scope is now complete. No live networking or milestone
completion is claimed. Further broad/special/LAN policy rules, protected-route
selection and DNS integration require the original gates or a separately
approved amendment; the deferred root window remains deferred.

**Approved next exception (2026-10-27):** pure single-lease route
preprocessing over plain include/exclude arrays, tunnel-family values, all tunnel
host addresses and an already classified fake LAN table. No `NetworkPolicy`,
metadata mapping, `usePushed` switch or OS adapter is included. Encode the full
PRD rules: broad checks on original includes; special-range skip/subtraction;
exclude subtraction (ignoring the `0.0.0.0/32` LAN signal); LAN-contained skip
without subtracting an enclosing LAN; exact tunnel-host skip without removing
enclosing routes; and missing-family rejection. Preserve the stated stage order
and explicitly pin family-reason precedence in the reviewed design. Reasons are
internal and provisional, limited to `requiresFullTunnel`, `specialPurpose`,
`excluded`, `localNetwork` and `familyUnavailable`; no M1b contract is frozen.
Use a caller-supplied shared work budget, not the planner's eventual constant or
route caps. Pushed-route rules ultimately belong to M1b; pushed-exclude and
editable-policy mapping remain with their later milestones. Measurement 7 may
still amend LAN behavior during reconcile. No protection-route selection,
ownership, DNS adapter, wire/persistence change or live application is authorized
by this exception. The user approved implementation; the peer reviews and the
lead implements/tests. Implementation is present in `RoutePreprocessing.swift`.
Following accepted peer design finding D1, the provisional order is exact
dedupe, family, original broad check, special ranges, user excludes, exact tunnel
hosts, then LAN. Unsupported families are reported once on the original include
before any fragment expansion. Own-host filtering follows subtraction so
generated host fragments are checked too. This pins internal reason precedence,
not a frozen wire contract. Partial subtraction is represented by final routes;
`excluded` is used only when an original include loses all surviving fragments.
LAN/host skips retain the actual candidate prefix and original include provenance.
Reporting each removed special-range remainder as a separate skipped item is
deferred (A6); current routes accurately show the remainder without claiming
complete details-view reporting.

An internal shared arithmetic budget carries raw-input/context reservations and
newly materialized fragments across both subtraction stages; no stage reset or
second raw charge for prior-stage fragments is allowed. Following A5, untouched
already-charged values pass through without rematerialization or another charge.
The public standalone list arithmetic still charges its unchanged result as
specified; the internal staged entry point reuses existing values. Fixed trusted
special constants are not raw per-lease inputs. Fixed-table scans and O(F*L)
LAN containment checks are documented (A7), with F candidates and L eligible
subnets bounded by the supplied input/fragment budget.

The first normal combined suite passed 31 tests / 3 suites. Disabling the
original-broad check made the narrowing regression fail; resetting the budget
before user subtraction made the shared limit regression fail. Both mutations
were restored. Those results precede D1/A5 and do not validate the revised
precedence/pass-through design. The superseded family-last validation chain was
cancelled to avoid competing builds; it is not counted as validation. The revised
normal suite passed 32 tests / 3 suites in 0.925 seconds. The final peer review
approved source/design pending the gate, with D1/A5/A7 resolved, A6 deferred and
D2 explicitly open. Negative controls on the reviewed design caught disabled
early-family rejection, disabled staged reuse and a per-stage budget reset;
every mutation was restored immediately. Focused TSan passed all 32 tests /
3 suites in 2.710 seconds. The complete gate then passed for the reviewed
precedence/pass-through design: 1,344 normal tests / 157 suites; 14 launch-shim
tests / 1 suite under TSan; then 1,330 tests / 157 suites under TSan, with the
existing known issue unchanged. App build, verifier controls and bundle
verification passed. The frozen named privileged lane remains unchanged at its
recorded SHA-256. This completes the approved offline preprocessing slice,
before the final D2 rule addition; it does not complete M1a/M1b, freeze
contracts, or establish live routing or DNS. The source remains uncommitted and
no privileged rerun occurred.

The user then explicitly resolved D2: add only `::/128` to the special-purpose
table. The table, decision log and source are updated. Focused normal validation
passed 33 tests / 3 suites in 0.336 seconds, including `::/127` full special
coverage and `::/126` retaining neighboring `::2/127`, plus unaffected unicast
IPv6. Removing the new rule made the regression fail; it was restored
immediately. Final focused TSan passed 33 tests / 3 suites in 2.626 seconds.
The complete gate passed for the final user-approved rule: 1,345 normal tests /
157 suites; 14 launch-shim tests / 1 suite under TSan; then 1,331 tests /
157 suites under TSan, with the existing known issue unchanged. App build,
verifier controls and bundle verification passed. The frozen named lane remains
unchanged at its recorded SHA-256. The approved offline preprocessing work and
D2 are complete; no live routing/DNS, milestone closure, commit or privileged
rerun is claimed.

**Approved follow-up (2026-10-27; implementation in progress):** offline two-profile logical
policy and DNS selection. Use existing canonical `DNSDomain` values and plain
ordered lease requests to compute provisional identical-prefix/domain claims
and recompute takeover. These are requested claims, not authoritative installed
ownership. Filter special domains; preserve nested relationships as information,
not proof of macOS resolver selection. Apply the stated domain cap by skipping
excess as `tooMany`; reject invalid server/search counts rather than truncate
(three servers, eight search domains). Local server filtering returns candidates,
not globally usable resolvers. No metadata/policy adapter, `usePushed` mapping,
protection next-hop selection, foreign-route/effective-global feasibility,
complete `NetworkPlan`, resolver entity shape, OS adapter, wire/persistence change
or live mutation is included. The user explicitly approved this narrower
sequencing exception. The lead implements and tests; the peer brainstorms and
reviews. Domain caps are applied after identical-request conflicts so another
lease's claims do not consume this lease's capacity. Operation/input bounds in
these helpers are caller-supplied and are not the planner's prefix-work limit.
No milestone is complete by this exception.

Implementation is present in `RequestedPolicyClaims.swift` and
`DNSCandidateSelection.swift`. Ordered, unique existing `LeaseID` values identify
logical requests. Identical keys select the earlier request; later conflicts do
not consume domain capacity, and excess domains are not reserved against later
leases. Strict nested relationships are information only. The operation limit
bounds raw rows/values, relationship comparisons and information records; it is
not the prefix-work budget. Search values remain explicit and are never promoted
into match-domain claims. Raw server/search counts are validated before output
dedupe, not silently truncated.

The candidate helper validates chosen literals using the existing metadata
validity rule, then filters unavailable families, link-local, supplied system
resolvers, excluded destinations and preclassified LAN subnets. It performs no
OS lookup or effective-global route check. Positive results remain candidates.
The initial restored normal run passed 17 tests / 2 suites; combined offline
TSan passed 50 tests / 5 suites. Negative controls caught replacing the earlier
route claimant, counting conflicts/special domains against the domain cap, and
accepting supplied system resolvers. All mutations were restored. The lead and
peer clarified `localhost` as a reserved namespace including descendants, per
verified RFC 6761 section 6.3; lookalike domains remain allowed.

Review F1 identified that a later invalid/search-over-budget request should not
discard the earlier logical selection result. The revised API returns the
completed earlier prefix plus the failed lease/index/reason, discards current
partial claims/information, and stops with an explicit unevaluated-input cursor.
It does not scan or allocate a failure list for remaining input. Negative limits
and duplicate evaluated lease IDs are trusted-caller errors and still throw.
No installed state exists or is changed by this helper. The revised normal suite
passed 22 tests / 2 suites. Restoring the former whole-input throw made the
failure-isolation regression fail; retaining partial nested information made the
rollback regression fail. Both changes were restored immediately. Restored
normal validation passed 22 tests / 2 suites in 0.023 seconds; combined offline
TSan passed 55 tests / 5 suites in 3.057 seconds. The revision review approved
F1's source/tests. The helper's stop rationale is explicit: handle the failed
request separately and recompute, not continue past it with a reset budget.
The complete gate passed for the reviewed replacement: 1,367 normal tests /
159 suites; 14 launch-shim tests / 1 suite under TSan; then 1,353 tests /
159 suites under TSan, with the existing known issue unchanged. App build,
verifier controls and bundle verification passed. The named frozen measurement
lane is unchanged at its recorded SHA-256. The approved offline phase is complete
with G1/G2 explicitly deferred; this is not M1a/M1b/M2/M3 acceptance or a live
networking result. No commit, push, merge or privileged rerun occurred.

The user explicitly resolved G1/G2 on 2026-10-27: reject DNS candidates inside
the existing static route-special table, and keep `home.arpa` plus descendants
out of VPN domain requests. The candidate helper shares the route table through
a read-only predicate rather than copying ranges. Its provisional rejection
order is family, link-local, special-purpose, supplied system resolver, excluded,
then eligible LAN. Structural literal/count validation still fails closed before
selection. Domain matching uses label-boundary suffixes; lookalike names remain
allowed, and user search suffixes are not promoted into match claims.

The source, PRD decisions and tests are updated for both choices. Combined
normal validation passed 55 tests / 5 suites in 1.657 seconds. Temporarily
suppressing the shared server guard caused ten assertions to fail across five
special-address cases; removing the home namespace guard caused six assertions
to fail across three cases. Both guards were restored immediately. Restored
normal validation passed 22 tests / 2 suites in 0.011 seconds; combined TSan
passed 55 tests / 5 suites in 2.022 seconds. The peer explicitly reviewed and
approved the restored G1/G2 source, tests and PRD with no findings. The complete
gate passed against the final G1/G2 checkpoint: 1,367 normal tests / 159 suites;
14 launch-shim tests / 1 suite under TSan; then 1,353 tests / 159 suites under
TSan, with the existing known issue unchanged. App build, verifier controls and
bundle verification passed. These are fresh results for both user-approved
policies, not substitution of the earlier checkpoint. The named frozen
measurement executable remains unchanged at its recorded SHA-256.

The approved offline two-profile/DNS-candidate phase and its review findings
are complete. These local results were obtained on an uncommitted worktree;
publication is addressed below. No merge or privileged rerun is implied. No kernel resolver selection, effective-global
feasibility, authoritative installed ownership or live DNS behavior is claimed.
Further offline protection/planner work needs its own explicit sequencing
exception. Runtime integration and contract freezing remain blocked by the
unresolved M1a evidence.

### Approved offline protection and combined calculation (2026-10-28)

The user approved protected-input modelling and complete proposed-plan
calculation conditional on peer agreement. The peer agreed subject to the
boundaries below. This extends the earlier offline exceptions only; M1a, M1b,
M2 and M3 remain incomplete, and this is not a delivered production planner.

Use internal provisional names, never `NetworkPlan`. Accept immutable supplied
route, gateway, system-resolver, eligible LAN and helper-interface values only.
No routing-socket, SystemConfiguration, metadata/policy adapter, `usePushed`
mapping, wire, journal, status, monitor, reconcile or runtime entry point is
included. Ownership exclusions come from a supplied trusted ownership set, not
`RTF_PROTO1`. Foreign host-route reuse grants no ownership. Resolver entity
shape, foreign-resolver diagnostics and OS selection semantics remain deferred.

Review checkpoints under this same approval:

1. S1: protection coverage and underlying-route selection over a supplied global
   candidate set, including every live gateway and the first eight raw system
   resolver slots. An address first appearing as a resolver beyond slot eight
   makes covering candidates unprotectable; a later duplicate cannot revoke an
   earlier resolver slot. An address seen only as a gateway before its first
   late resolver occurrence still triggers that conservative skip. Exclude proven helper routes and all helper-tunnel interfaces;
   most-specific reject/down/blackhole routes do not fall back to a default.
   Underlying lookups default to unscoped routes; ambiguous equal-best rows are
   unprotectable. This is a conservative prototype assumption, not a measured
   assertion about the kernel. IPv6 link-local next hops require an explicit
   interface. An exact protected host candidate is unprotectable: it cannot
   coexist with a physical host route for the same address. Emit protection only
   if another surviving broader candidate still needs it. Review before S2.
2. S2: ordered-lease composition using the existing special/exclude/LAN helpers,
   foreign exact-route checks and requested claims, then protection and DNS on
   the resulting global table, domain filtering and caps. Test that protection
   skips are monotone and need no fixed point. A valid later lease may change an
   earlier DNS result; a failed later request must preserve the earlier result
   exactly and stop with an explicit unevaluated-input cursor.

The user chose **count each reference**: own-gateway protection is referenced by
its gateway owner, system-resolver protection by the leases whose routes cover
it. Count each protection against every referencing lease's 512-route cap and
once against the helper-wide 2,048-route cap. Reject only the newly evaluated
lease if its addition would exceed any candidate cap, including an earlier
lease's cap; retain the previously completed plan unchanged. Never silently
accept an earlier lease above its cap. Bound prefix work at 4,096 per lease;
caller-supplied snapshot-input and operation limits are separate bounds.

Open M2/M5 item: runtime policy when a recompute or takeover would push an
already connected lease over a cap. This pure calculation reports failure and
ends no lease. A DNS server equal to a live gateway is unusable by the existing
physical-protection and effective-route rules, not a new policy exception.

The lead implements and tests; the peer brainstorms and reviews only. No sudo,
reboot, networking interruption, OpenVPN work, commit or push is authorized by
this exception. Record test and review results before claiming completion.

S1 local evidence: 20 focused tests / 1 suite passed normally and under TSan
in separate `.build/offline-normal` and `.build/offline-tsan` scratch directories.
Fourteen private-copy guard mutations were each caught by the actual S1 test
suite; unmodified and restored-copy baselines passed. The real source/index were
not mutated. Coverage includes exact-host collisions in both families, first
resolver-slot retention, late gateway/resolver overlap, raw duplicate slot costs,
trusted interface-set completeness, owned-row filtering, marker non-authority,
scopes, ties, unusable next hops and explicit resource bounds. Three harness
startup failures (Testing search paths, overload selection and runtime framework
path) were corrected and are not counted as regression detections. The earlier
interrupted shared-cache run failed linking TSan symbols before tests; no shared
build cleanup or frozen measurement rebuild was used. Final S1 peer clearance
was explicitly cleared with no open findings. S2 implementation may proceed.

S2 joint clarifications: cache each lease's preprocessing and charge it once to
its own 4,096 budget. Statically reserve its own DNS candidates (at most three),
its own gateway and the unique system resolvers covered by its own routes;
reservation does not depend on later claims or coverage. Repeated global work
and later protection materialization use only the separate operation allowance.
DNS fallback hosts must not equal any live gateway or system resolver, so they
cannot introduce protection demand. Fallback is permitted only over a usable,
unambiguous foreign default or no route, never over another client's split
route. Static host eligibility needs a non-special requested match domain, not
a finally selected domain. A winning host remains and counts even if its lease
later loses all domains; removing it would feed back into host ownership.
Domain claims occur after final effective-route DNS usability. Valid later
leases can release earlier domains; failed ones return the stored prior result.
All live context gateways remain dependencies even when their owner has no
selected policy yet; protection references can therefore name an owner absent
from the selected lease array. Caller-contract errors throw for the whole call;
policy/resource failures return the evaluated lease's failure and stored prefix.
A server equal to any supplied helper tunnel host is unusable, both for host
fallback and through a broader tunnel route. Search suffixes that cannot be
selected are reported separately, with `serversUnreachable` or `noMatchDomains`,
never silently dropped or promoted into match-domain ownership.

S2 initial combined normal coverage passed 70 tests / 4 suites. The expanded
pre-review offline runs passed 103 normal and 104 TSan tests / 7 suites (the
latter included the subsequently added scoped-copy case). Nineteen private-copy
S2 mutations were each caught by the real S2 suite; baseline/restored copies
passed and no real source/index was mutated. These precede the local-host and
search-skip review fixes; final reruns and four added mutations are pending.
The 2,048-route boundary took 74.5 s initially, then 91.4 s with cached intervals
alone. Pruning distinct equal-length canonical comparisons reduced the measured
boundary to 3.3 s without reducing logical operation charges or changing nested
order. A 3,844-pair interval/containment oracle and old exact-budget tests passed.
After the local-tunnel-host and explicit-search-skip fixes, the complete offline
suite passed 107 tests / 7 suites normally (2.537 s) and under TSan (14.159 s).
Peer source re-review approved both fixes and the documentation with no open
source findings. The expanded 23-control mutation run passed: every weakened
guard failed its target regression, and unmodified/restored-copy suites passed;
real source files were unchanged. The exact staged public/private-content
checks passed (six patterns, 646 history commits, 90 controls). The complete
repository-wide gate failed in the remaining TSan phase: 1,419 normal tests /
161 suites passed (232.826 s, existing known issue); isolated launch TSan passed
14 tests / 1 suite (9.319 s); the remaining 1,405 TSan tests / 161 suites failed
with 121 issues including that known issue (419.574 s). Failures span runner
I/O, lifecycle assertions and many 60-second UI timeouts; the log contains no
ThreadSanitizer data-race report. App build/verification stages did not run.
The cause is not established; an unchanged TSan-remainder retry is diagnostic,
not acceptance or permission to weaken tests. The unchanged retry also failed:
1,405 tests / 161 suites, 107.881 s, four issues including the known issue. Its
three new assertions were confined to one existing password-journey test reading
nil metadata after connected state; broad timeout failures did not recur.
Read-only post-retry inspection found 1,049 user processes below a 5,333 limit,
no matching leftover test/build processes, and the tunnel count unchanged at 447.
These are current observations, not proof of conditions during either failure.
A detached `e1adda8` baseline worktree with independent scratch products is
running the original two-phase TSan check; no default build cleanup, foreign
process termination or networking change was performed. Full-gate validation
is incomplete. The isolated baseline `e1adda8` subsequently passed its unchanged
TSan launch stage (14 tests, 2.243 s) and remainder (1,353 tests / 159 suites,
109.602 s, existing known issue). This single baseline pass does not establish
causality for the intermittent head failures.

**Separately authorized gate fix (2026-10-29):** source review established that
OpenConnect's first up status already carries metadata, but the session emits
`tunnelUp` before `metadataReceived`. The runtime publishes connected state on
the first event, so details can still be nil until the next event is consumed.
The user explicitly chose publishing metadata first, rather than deferring the
runtime fix. Swap that first-up publication order and add a deterministic
session-order regression, with a failing original-order control. Keep the real
end-to-end metadata assertions and all deadlines unchanged. This narrowly
changes existing connection-event ordering; it does not authorize route/DNS
runtime integration, milestone acceptance, commit or push. It is not claimed to
explain every earlier timeout. The new session-order regression failed against
the original code with metadata index 2 after tunnel-up index 1. The source now
publishes metadata first from the same validated status; peer review approved
this change and the deterministic test, with reconnect/duplicate behavior and
strict end-to-end assertions unchanged. Focused normal validation passed 20 tests
/ 2 suites (148.303 s), and TSan passed the same 20 / 2 (236.907 s). No other
session-started compiler or test process remained at the pre-gate check. Host
load was still elevated (1/5/15-minute averages 26.36/45.20/39.74), so this is not
claimed as a quiet-host result. A fresh full gate runs serially with no other
work started by this session. No gate composition or deadline has changed.

The fresh complete gate passed on the unchanged staged source snapshot:
1,420 normal tests / 161 suites (183.968 s), isolated launch TSan 14 / 1
(3.597 s), remaining TSan 1,406 / 161 (231.800 s), with the same existing known
issue; app build, verifier controls and final app verification also passed.
The named measurement binary still matches its recorded SHA-256. This closes
the local validation for S1/S2 and the separately approved ordering fix, not
M1a/M1b/M2/M3 acceptance. Earlier failed runs remain recorded above; the single
baseline pass and ordering regression do not prove every earlier timeout's cause.

The user separately authorized committing and pushing this checkpoint to the
existing feature branch. No merge or PR was requested. Result-only documentation
is updated after the gate and rescanned before publication; source/test files
remain the exact tested versions. The diagnostic baseline worktree is disposable,
not another implementation branch.

### Approved offline whole-batch apply simulation (2026-10-29)

The user approved an offline apply/rollback prototype backed entirely by fakes;
the peer agreed to the narrowed whole-batch boundary. The lead implements and
tests; the peer brainstorms and reviews only. Record this exception before code.
Use internal provisional types, not a production applier or `NetworkPlan`.

Compile a complete successful requested composition and supplied interface map
into bounded symbolic protection, tunnel and per-lease DNS operations. DNS
values remain semantic values, not resolver entities/keys. Execute only against
an in-memory world, in protection/tunnel/resolver order with symbolic begin and
commit checkpoints. Inject failure and cancellation at every boundary, including
before commit; rollback/cleanup reverses acknowledged completed writes.

An in-memory receipt means only that this batch's add was acknowledged, analogous
to applied evidence. Removal requires that receipt plus a fresh match of every
observable field/value. A marker or matching value alone grants no ownership.
No invented OS generation/CAS primitive is permitted. An identical foreign
replacement is not detectable, and a replacement between read and delete is
also the existing documented race; tests must demonstrate these limitations,
not falsely claim stronger ownership. Changed fields observed by the fresh read
are preserved and reported. An ambiguous write with no acknowledgement is left
and reported without ownership.

Known foreign protection reuse is read-only; a new protection-add collision is
also reused without ownership or later deletion, per the existing PRD rule.
A new tunnel-route collision conservatively aborts and rolls back the batch in
this prototype, rather than implementing production's partial conflict skip and
DNS re-plan. That deliberate simulation boundary does not amend production
conflict policy. Resolver collisions never overwrite foreign values.

Choose simple conservative cleanup: stop on the first removal error, keep the
remaining receipts and original failure cause, and permit one bounded idempotent
retry per call; already-absent resources count as success. Do not remove a
protection while a batch-owned or ambiguous tunnel route may remain. Never
report committed/ready after failure or incomplete rollback. Validate input,
resource, action and trace bounds before any simulated effect; refuse further
apply work for a cancelled/finished attempt.

This is whole-batch only: no per-lease transitions, shared-reference release,
reconcile, interface-purge assumption, journal, serialization, restart/crash
recovery, store-session behavior or post-commit ambiguity contract. No OS calls,
root, sudo, VPN interruption, production integration, wire/status changes,
contract freeze, milestone acceptance, commit or push are authorized by this
exception. M1a and every production networking milestone remain unresolved.

Code-review blocker H1: caller-held residual/stale handles must not delete a
resource needed or newly created by a later helper attempt. Keep a bounded
helper-local resource-to-attempt claim map (not an OS generation). Refuse an
apply whose keys are claimed by another attempt, and let cleanup act only on
its own still-current claims. Release claims only after absence/removal;
changed/unacknowledged rows remain reported, non-deletable residual claims.
This also protects stale-handle replay after another attempt creates an identical
value. Retain the documented indistinguishable *foreign* replacement limitation.
The simulation retains at most 128 finished attempts per World; action bounds
are checked upfront, not dynamically metered. Tunnel removal is explicitly
simulated, not proof of the pending interface-detach behavior.

The initial 20-test/20-mutation evidence preceded H1 and is not final acceptance.
After the claim-map fix, 23 focused tests passed normally (0.014 s) and under
TSan (0.086 s). The peer approved the changed source and three cross-attempt
regressions. All 23 post-H1 private-copy mutation controls failed their intended
regressions, with unmodified/restored suites passing and real source untouched.
Combined offline validation passed 130 tests / 8 suites normally (8.202 s) and
under TSan (29.029 s). Current simulation source/test hashes are recorded in the
local validation handoff. No session-started test/compiler job remained before
the repository-wide gate; the load precheck was 70.34/99.72/90.11 and the actual
start was 114.07/106.62/93.38, so no quiet-host claim is made. Peer final approval
accepted the post-H1 source hashes, tests and mutation evidence.

The complete gate passed on the exact staged source: 1,443 normal tests /
162 suites (142.956 s), launch-shim TSan 14 / 1 (4.497 s), remaining TSan
1,429 / 162 (231.154 s), with the existing known issue unchanged. App build,
verifier controls and final app verification passed. The named measurement
binary remains unchanged at its recorded SHA-256. Only this result documentation
changed after the gate; publication-index checks are rerun after staging it.
No real networking or journal code was added. This completes the approved
offline whole-batch simulation, not a production applier or M1a/M1b/M2/M3
acceptance. These results were obtained before publication. The user subsequently
authorized committing and pushing this validated checkpoint to the existing
feature branch, without merge or PR creation. Only this publication record was
updated after validation; source and test files remain the gate-tested versions.

### Publication preflight and authorized push

The user authorized committing and pushing this feature branch, without merge
or PR creation. Staging exposed that `check:public-content` examines the index;
earlier working-tree gate passes did not cover the newly unstaged publication
snapshot. It rejected intentional public loopback/link-local constants and
negative fixtures. The user explicitly approved a narrow scanner correction,
not bypassing or disabling that gate.

The correction permits only exact canonical double-quoted literals in three
reviewed source/test paths. The filter's own source can declare only the union
of those same public tokens. Remaining text on every matched line is rechecked;
no entire file or arbitrary subnet is ignored. NUL-framed Git records preserve
exact paths even with colons/newlines; raw findings are not printed. Git and
filter errors fail closed. The staged-index boundary is explicit in the script
and Taskfile. CI and the local gate run the new temporary-repository controls.

All 22 controls passed, including same-line private address/hostname data,
unapproved tokens/paths, binary text, malformed records, index/worktree
separation and Git/filter errors. A private-copy mutation weakening exact-path
matching made the colon-filename regression fail; the real source/index were
never mutated. The external private-pattern scan passed six patterns across
645 commits and 90 controls. The final staged snapshot passed public-content
checking. Final peer security review approved the scanner source, controls and
CI integration with no findings. The complete staged gate passed: all publication
controls, 1,367 normal tests / 159 suites, 14 launch-shim tests / 1 suite under
TSan, then 1,353 tests / 159 suites under TSan, with the existing known issue
unchanged. App build and both verification targets passed. Only documentation
of these results changed after that gate; the final index is checked again
before commit. Address detection is now case-insensitive, a deliberate tightening.
The reviewer also proposed building reserved fixtures from octets without a
scanner change. That alternative was not shown in the user prompt: the user
chose the narrowly described scanner fix over stopping the push, not over that
alternative. No rejection of the octet representation is attributed to them.
Exact unused allowlist entries are not yet rejected (non-blocking drift check);
findings intentionally use ordinals rather than echo potentially private paths.
The user allows a per-command SSH-timeout retry if needed. Host-key verification
must not be relaxed. Commit/push applies only to the feature branch; merge and
PR creation are not authorized by this publication request.

M4, M5 and M6 may run in parallel after M3 when their files are disjoint (editor and profile store; helper monitor; app probe); the lead integrates.

## Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Supplemental resolver falls back to public DNS while its servers are unreachable | Failure mode 2 returns | Measured first (M1a); decision amended before freeze |
| A `DNS` entity alone is ignored | Domains do not resolve | Measured first; minimal journaled `IPv4` entity if required |
| Another VPN client or forwarder owns the same domain or prefix | Unpredictable resolution | Reported (M7); never modified; `EEXIST` skips |
| A split route covers another profile's gateway or a system resolver | Reconnect or all DNS breaks | Protection host routes over the global plan (M2) |
| Degraded journal leaves a protection route on a physical interface | Failure mode 4 for that address | Reported in diagnostics; documented manual removal |
| Route expansion from adversarial excludes | Helper time and kernel table growth | Work bound 4,096; output cap 512 per lease |
| Concurrent apply, reconcile and teardown | Inconsistent state | One network actor; fixed lock order; journal phases |
| A gateway hostname falls inside another profile's match domain | That profile's auth resolves through another tunnel | Reported as information |
| Lane collides with live routes or domains | False results | Documentation prefixes, `.test`, marker-filtered baselines |

### Search domains (M4; from PRD #50, 2026-12-31)

The user's own search domains, with their control in the editor. They came here from
[PRD #50](50-routes-and-dns-editor.md), because a DNS measurement decides how
they can be written: `explicit-search` in
[the measurements](../docs/network-measurement-spike.md), which has not run yet.

Nothing is written for them before that measurement. macOS already searches a
VPN's match domains by itself when `SearchDomains` is left out (measurement 3).
So a short name below a name that the user adds to the VPN should resolve as
well. That is a conclusion from measurement 3, not measured for an added name.
If the measurement shows no need for more, leaving search domains out is a
decision to record here, because it changes the criteria below. The measurement
runs before the first release, in a session in which the VPNs are off anyway.

- [ ] The measurement has run, and its result is recorded with the decision that follows.
- [ ] Search domains change the applied plan as specified, within the policy's bounds, and survive a round trip.
- [ ] The Routes and DNS tab has a control for them in its DNS group, as in the mock `editor-routing.html`. The pull request has side-by-side pictures, and lists a larger deviation under `Mock deviations` with its reason; an absent list claims parity.
- [ ] The applied state on a live VPN is recorded on the live acceptance issue #52.
- [ ] Changing the routes choice leaves the search domains unchanged, and a round trip through the tab preserves every other policy field.
- [ ] The tab says that a change counts the next time the VPN connects. `docs/configuration.md` is updated.

## Where to pick up

**Current (2026-12-31).** Routes and scoped DNS work with two real profiles
(see "DNS pilot: first use with two real profiles"; those were route-slice
builds). Every build has them now: the route-slice build and its switch are gone,
and the production helper reads and writes the route table and the resolver store
(`ProductionNetworkAccessTests`). No build without the switch has run as root or
with a real gateway yet. This PRD stays open.

Passed as root with stand-in gateways on 2026-12-31: leaving out reported
routes (M4), a local network that takes a route (M5) and a silent gateway (M6);
see [the results](../docs/live-helper-verification.md#local-network-silent-gateway-left-out-route-and-bound-check-cases-2026-12-31).
The two scoped-DNS fault cases (M3) passed on 2026-12-28.

Passed with two real gateways, on one host, on 2026-12-29 and 2026-12-30 (see
the pilot's results for the builds and limits): both VPNs side by side, separate
disconnects, a name added by the user under the earlier administrator approval,
and quitting the app while connected. The network was changed with both VPNs
connected: Ethernet off and on, with Wi-Fi available. Both stayed up in one run
on 2026-12-29; in another, one VPN ended by itself and left nothing behind. The
network change in the session of 2026-12-30 passed.

Built with automated tests, without a root case or a run with a real gateway
that has passed: the user's own routes and DNS servers, the switches for what the
gateway reports (M4), the approval in the app, names that start while the VPN
is connected (M3), and protection routes that follow the Mac to another router
(M5, root case `network-router-change`; see "Network monitor (helper)"). The
root case `names-approved` covers the user's own route, name and DNS server and
both switches in its last connection; it has not run yet.

Still to do:

- M1b: the root cases and a run with real gateways, with a build that has no switch.
- M5: the root case `network-router-change`, and a real change of network.
- M4: search domains, with the criteria under "Search domains" above. First a
  measurement: macOS may use a match domain as a search domain by itself.
- With real gateways: sleep and wake, a restart of the Mac, a helper crash,
  days of use, a left-out route, network changes other than the one above, and a
  server that goes silent.
- The rest of the M3 acceptance evidence.
- M7: the guide read by a second person.

**History (2026-12-22).** The M3 DNS slice of the 2026-12-19 plan is built
on `feature/prd-4-split-routing-and-scoped-dns` (D1 to D4, last `b3f3096`):
fixture-only scoped DNS in route-slice builds, the broker-owned fixture DNS
case, the D3c lane fault cases (`dns-readback-drift`,
`dns-crash-recovery`) and the supervised two-profile run
(`--dns-supervised`). None of it has run live yet. M3 itself stays open:
real profiles stay held (the production readiness criterion, live
configd-restart re-add, and domain ownership and takeover are not built).
D5 adds the resolver and the special-domain skip reasons to the connection
details (protocol 0x7F04).

Pending user tests, for one combined session (none run one at a time):

1. The route-slice lane with every case, the D3c DNS cases included
   (`docs/live-helper-verification.md`, "Scoped-DNS lane cases"). Any
   agent whose socket filter proxies port 53 must be off first.
2. A live session with a fresh route-slice app:
   `Scripts/run-live-session --phases all --dns-fixture --dns-supervised`
   (`docs/verification.md`, "Supervised two-profile run"). The app's
   provisioning profile lasts 7 days, so build it close to the session.
3. Measurement 1's offline-publication half: closed on 2026-12-31 as not proven.

**History (2026-11-27).** Work continues on `feature/prd-4-split-routing-and-scoped-dns`
(worktree `../zeo-vpn-bar-prd-4`), which now includes the route-only slice
(merged from `feature/prd-4-route-slice`). Measurement results 9-17 are in
`docs/network-measurement-spike.md`; live app checks are in
`docs/live-helper-verification.md`. The route-only slice passed live checks
on 2026-11-20 and 2026-11-27 (connect, disconnect and helper-crash recovery,
IPv4, one profile). Next, in order:

1. Done 2026-11-27: the decisions the measurements contradicted are amended
   (search domains, measurement 2, M3 acceptance); measurement 7's recovery
   design waits for measurement 7b.
2. Build M2's routing parts under the 2026-11-27 exception (no user runs).
3. Then one combined user session: the remaining M1a batches
   (`offline-publication`, `empty-default`, `unmatched-default`; script
   reviewed and parked), measurement 7b, a lane-only
   `SupplementalMatchDomainsNoSearch` case, M2's lane cases and a live
   two-profile check.
   Record the results, amend any contradicted decision, and close M1a once
   `task gate` passes at that head.

Pending user tests are queued, not run one at a time: the user asked on
2026-11-27 for long build stretches and rare combined sessions.

**Combined session (2026-12-01).** Run A exercised both measurement 8
batches (`empty-default`, `unmatched-default`) and ended with the owned
state and resolver baseline restored (results under External facts); the offline-publication half of
measurement 1 was skipped by the user and stays open. Run B:
measurement 7b completed with every record observed and the baseline
restored (see "Measurement 7b"); the lane-only
`SupplementalMatchDomainsNoSearch` case completed: short names were not
expanded and the search list showed no match domain, but the match controls
were inconclusive (each counted one rejected DDR SVCB query as a critical
fixture reject; see "No-search control" below). Run C: the route-slice lane cases passed (pass record
`s7-and-m2-cases-and-owned-resource-cleanup`). The live two-profile check
stopped when a GlobalProtect profile's connect failed with "the gateway sent
more settings than supported" and no routes. The likely cause is extra
GlobalProtect search suffixes; the typed-overflow fix (2026-12-01 decisions)
targets it. On the live rerun (`bc4b2df`, below) the profile applied its
routes; the original overflow kind remains unconfirmed because app status
carries only the aggregate Boolean.

**Live two-profile check (2026-12-01, `bc4b2df`): passed** as two-profile
coexistence and cleanup. Two real profiles connected concurrently on separate
tunnels and disconnected independently; with all profiles off, the routing
table showed no difference from before and the journal (schema 2) held 0
records. The GlobalProtect profile that failed before the typed-overflow fix
now applies its routes. The two real profiles share no identical prefix, so
owner skips and takeover are covered by the lane (Run C), not by this check.

**No-search control (open).** Each inconclusive `matchControl` in Run B's
`SupplementalMatchDomainsNoSearch` case returned `firstAnswer` and logged
one non-nonce DDR SVCB query rejected as `underscoreLabel`. Uninvestigated:
why the fixture counted that reject as critical, and whether a clean rerun
validates suppression. The controls stay inconclusive and the key stays
outside the product contract.

**Measurement 7's equal-key design (agreed 2026-12-02).** Prevention by the
pre-install local-network check, recovery by verified withdrawal with
reinstall suppression, and **LAN recovery incomplete** with a manual
reconnect suggestion when that does not restore the LAN (decision log). Next:
implement both in M5's reconcile with fixture tests. A LAN known at install
time keeps precedence (skip). Measurement 7c
ran on 2026-12-11 (results under "Measurement 7c"): on the fixture, two
tunnel halves kept the LAN's connected route in both orders and made
withdrawal a sufficient recovery, while a LAN equal to one half reproduced
the suppression. Splitting was rejected on 2026-12-13, also for a LAN that
appears after installation (decision log).

**M5, a local network that appears under an installed route (written
2026-12-30, on a branch; not proven on a real interface).** The helper's
periodic route check does it; there is no network monitor yet. It reads the
attached networks with their interfaces. A collision is acted on at the
second look that finds the same network on the same interface:

- Only a private network of an ordinary size takes a range: IPv4 from /16,
  IPv6 unique local from /64. A network chooses its own addresses, so a
  hostile one could otherwise claim every range of the VPN. For any other
  network the VPN keeps its route, and the report says so
  (`localNetworkKept`). The same limit holds at the connect, and for a range
  that is already outside: it goes back to the VPN when only another kind of
  network holds it (decision of 2026-12-31). If that network's own route has
  exactly the VPN's range, macOS refuses the VPN's route. A hostile network
  can still claim a fitting private range.
- The helper does not withdraw a route that a DNS server of the VPN needs
  because of a local network.
- Only the exact owned route goes, matched right before the delete. The
  VPN stays up. If the system itself replaced a route that the VPN keeps,
  that is a loss, and the VPN ends.
- The route, also one left out at the connect, comes back at the second look
  that finds no ordinary private network with the range, planned and written
  as a takeover is. Until then the reason is `localNetworkGone`; the system's own row can outlive its network, so it is
  tried again. A wider route waits while a local network inside it, also a new
  and smaller one, has no route of its own.
- **LAN recovery incomplete** is the skip reason `localNetworkUnreachable`
  (protocol 0x7F09). It is reported until the network's own on-link route
  is back on its interface, one host of the range selects it, and no
  protection route inside the range leads to a router. No packet is sent.
- With an equal key this state is expected, not an exception: in
  measurement 7b the withdrawal alone did not bring the connected route back
  within 10 s. The text asks the user to reconnect the interface; whether
  that helps on a real interface is open.
- Open: the delete is by key, as in every release, so a system route that
  takes the key between the match and the delete would go with it. In 7b the
  system did not replace the tunnel route. A root case with this code has to
  confirm that before the equal key is used daily.
- While a part of the VPN may be outside the tunnel, a notification and a
  line in the profile's popover row say so. The report lists those ranges
  before all others, so a full list cannot hide them all.
- Not done: IPv6 on a real interface. Protection routes and new system
  resolvers are followed since 2026-12-31 ("Network monitor"), not run yet.

**Run C rerun (2026-12-02, `daa2ece`): passed** with lane exit 0, every case
passing (pass record `s7-and-m2-cases-and-owned-resource-cleanup`), including
the live shared-protection re-point case `network-protection-repoint` (IPv4
same-kind re-pointing is enabled from 2026-12-01). A sampled dump without
exactly one allowed protection row would have failed the case, and an
incomplete window would have left it inconclusive (lane exit 75). Both
windows were complete and clean: connect 643 dumps before and 1 after,
release 93 before and 1 after, 0 read errors, 0 violations. Every sampled
dump contained exactly one allowed row; gaps between dumps and a sustained
hold after either move remain unverified (one dump after each move). Live
re-pointing in the app (a real roam) remains untested.

**Offline M3 lifecycle (2026-12-02, `ceb7abf`).** `ResolverLifecycle` is
built and unit-tested but not wired: no production store session or guard
table exists yet, publisher activation stays held, and the per-server `/31`
guard derivation is deferred. Wiring it is M3 work after the open
publisher-activation items below.

Open items beyond M1a are listed under Open questions. The dated checkpoints
below are history: their "next" steps and their lists of unresolved
measurements are superseded.

**Historical (2026-10-15).** M1a on `feature/prd-4-split-routing-and-scoped-dns` (worktree `../zeo-vpn-bar-prd-4`). The spike harness is implemented in the privileged test lane (`docs/network-measurement-spike.md`) and approved at `4514819`: `task gate` passed, independent review and security audit approved. Steer-and-execute record: `.claude/agent-briefs/prd-4-m1a.md`.

Non-root preparation on 2026-10-15 addressed the two deferred nits: genuine settle expiry followed by an unchanged guarded baseline is restored, while observation errors propagate; routed `serverUnreachable` is documented as the silent-endpoint control. Independent corrected-source review found no remaining correctness findings. The corrected full gate passed with 1,295 tests / 153 suites normally and under ThreadSanitizer; harness self-tests, desktop lane controls, build/signature checks and command printing passed. This is preparation evidence, not root measurement or production route/DNS acceptance.

Selectable batches were added on 2026-10-15 so VPN work can resume between independently restored runs. The final restored focused run passed 73 tests / 8 suites plus desktop CLI, real-printer and named-Task controls. Actual dispatch mutations compiled and failed their intended regression guards before restoration. Independent final review and static security audit found no remaining findings. The lead's full gate passed 1,300 tests / 153 suites normally and under ThreadSanitizer, with the existing intentional AsyncGate known issue. This validates desktop harness behavior only; root measurements remain pending.

### Paused checkpoint: 2026-10-15

- User deferred all root measurements, planning to resume in a fresh session on
  2026-10-16. This is a handoff, not a scheduled task or permission to interrupt
  a working VPN. No root run, packet capture or live network/helper/app change
  occurred during batching work.
- Validated harness commit: `0c7e95b0d5bba108666feab32554008c67a19933` on
  `feature/prd-4-split-routing-and-scoped-dns`, in `../zeo-vpn-bar-prd-4`.
  Later documentation-only checkpoint commits do not supersede this harness
  evidence. Nothing was pushed or merged into `main`.
- After that commit, `task privileged:self-test` and
  `task privileged:network-spike:build` both passed; strict signature verification
  passed. The printer validated `store-lifetime,detach` and emitted the exact
  three cases (`sameSessionReplacement`, `otherSessionReplacement`,
  `normalDetach`) and staging/recovery instructions, without executing sudo.
- Suggested first batch: `store-lifetime,detach`, which has no API lookup timeout
  loops. Actual duration is not measured. Use
  `task privileged:network-spike:command BATCHES=store-lifetime,detach` to print
  its commands. Do not omit `BATCHES` accidentally: omission selects the full matrix.
- All 8 milestone checkboxes remain open. Harness implementation and desktop
  validation do not establish measurements 1-8. M1b and M2-M7 remain pending;
  production split-route/scoped-DNS application is not implemented. Live user
  acceptance remains separate from desktop harness evidence.

### Current follow-up: 2026-10-16

The user resumed testing and approved the first `store-lifetime,detach` batch.
After user-operated prerequisite preparation, the real-terminal launcher staged
the validated test products and captured an overall baseline. It then remained
at the plain-DNS confirmation prompt despite repeated input. Process inspection
showed the reader outside the terminal foreground group. The user interrupted
the attempt; observed lane/launcher processes are gone, and the private log ends
with batch/capture exits 130. No per-case recovery output or measurement result
was emitted. No mutation-bearing case is established as run. Subsequent
user-operated read-only overall verification passed with
`manifest-resources-absent-and-baseline-restored`, verification/capture exits
both 0. Old staged executables and manifests remain preserved. The user may
resume VPN work and the DNS watcher; root measurements are paused until the
lead announces readiness and a fresh downtime window/preflight is agreed.

The user requested password-only interaction for future already-approved online
batch launchers, plus clear phase/case/cleanup progress. The agreed follow-up
adds a foreground check that fails promptly instead of hanging in direct
interactive mode, an explicit online-only preflight acknowledgement (not a claim
of measured DNS absence), native desktop PTY regressions and flushed fixed-ID
progress. Preflight and all ownership/cleanup guards remain mandatory. Full,
offline and default-DNS selections must not gain implicit consent. The restored
fixes passed 76 focused tests / 8 suites, selection/printer/Task controls and
8 native scenarios. Actual mutations reproduced the background-input and
unwanted-prompt stalls, blocked full-pipe cleanup without the nonblocking fix,
produced false baseline success when classification was broken, and failed
exact event delivery when progress writes were removed. All were restored;
independent final code review and static security audit found no findings.

The lead's full gate passed 1,303 normal tests / 153 suites with the existing
intentional AsyncGate known issue, then stalled under ThreadSanitizer. A sample
of an unchanged fork-launch test shows fork-atfork/corecrypto/sanitizer lock
waits alongside concurrent UUID-generation lock waits; this supports a runtime
lock-order stall, not a proven complete lock ownership cycle. The owned gate
was stopped and its observed processes exited. No sanitized aggregate was
produced; later app build/bundle checks were not run in that attempt. The full
gate is not green.

Subsequent bounded, unchanged-source sanitized diagnostics passed: 14 launch-shim
tests separately and the 1,289-test exact complement in 158.812 seconds. The two
pre-existing sanitizer-disabled exit tests were unchanged. Original sanitized
inventory proof found 1,303 unique canonical IDs partitioned without overlap,
omissions or extras. Actual shim IDs and complementary runtime selection/counts
were checked; no per-ID XML equality is claimed because the CLI produced no
xUnit file. A live complementary-run sample showed active sentinel scanning,
not the original fork wait; its earlier 120-second timeout was inconclusive.
The user approved a permanent two-phase sanitized recipe with a shared exact
selector, unchanged assertions/exclusions and fail-fast behavior. The approved
runner is now implemented with one shared exact selector and a regression guard;
independent review and static security audit found no findings.
Actual valid-YAML mutations removing sanitizer instrumentation, deleting the
second phase and diverging one selector each failed that guard before restoration.
Focused tests passed 77 tests / 8 suites.

A fresh complete gate subsequently passed EXIT=0: 1,304 normal tests / 153 suites
and two sanitized phases of 14 and 1,290 tests, with the existing intentional
AsyncGate known issue and pre-existing sanitizer exclusions unchanged. All
source/privacy/security, build and unsigned app/bundle checks passed. Framework
suite counts are not summed across phases; the diagnostic 1,303-ID count is
historical, before the new recipe regression. This gate supersedes the stopped
attempt as validation evidence, not as proof that future runtime stalls are
impossible.

Validated harness candidate: `f5eba7877abf5fa212d52c4961e2918c5d389061`.
Subsequent `privileged:self-test` and `privileged:network-spike:build` passed,
including native terminal/pipe controls and test-lane signing; strict signature
verification passed. Canonical printing for
`BATCHES=store-lifetime,detach ONLINE_PREFLIGHT_CONFIRMED=1` selected the three
intended cases. Independent activation review matched the private launcher's
candidate and all three product digests to the actual built files and verified
the lane signature. The reviewed replacement is ready: password-only interaction,
visible fixed-ID progress, a fresh baseline and independent final verification.
It does not reuse the old resolver snapshot after VPN work. No measurement case
has yet completed. Root work stays paused until the user chooses a fresh downtime
window and preflight; no automatic VPN disconnection or root launch is authorized.
All milestone boxes remain unchecked. Later documentation-only receipts do not
supersede the tested/built candidate above.

### Close-session checkpoint: 2026-10-16

User requested a fresh session on 2026-10-17. At this checkpoint no active lane,
Swift test or test-helper process was observed and no replacement-launcher retry
log was found. There is no recorded completed measurement case. The stopped
attempt's baseline verification already passed; no overnight job, automatic root
run or VPN interruption is scheduled.

Portable harness implementation and operating instructions are tracked in the
repository. Private logs, recovery nonces, product digests and the machine-specific launcher remain
outside git deliberately. Temporary files/build products may be absent tomorrow;
recreate and verify the private launcher from the canonical Task command below
if needed, rather than relying on a scratch path from this conversation. Source
candidate `f5eba7877abf5fa212d52c4961e2918c5d389061` remains the validated harness;
later documentation-only checkpoints do not invalidate its evidence.

Resume in `../zeo-vpn-bar-prd-4` on the existing feature branch. Read this dated
checkpoint, the agent brief, the runbook and applicable machine-local instructions
(the primary checkout's ignored `CLAUDE.local.md` if not present in the worktree).
Verify git/artifact state and obtain a fresh user-chosen downtime window before
network preflight or root execution. User may keep their VPN/DNS workflow running
until ready; do not silently stop services or alter DNS/routes. All 8 milestone
boxes remain unchecked.

### Checkpoint: 2026-10-17

This checkpoint supersedes the historical next-batch/readiness statements above.
The first measurement-bearing root batch and its verified restoration are
recorded under External facts. The actual detach failure cause is unknown.

Source commit `410d04f` adds the logged single-command launcher and bounded,
allowlisted worker diagnostics. Independent launcher review approved its 15
offline controls; independent static diagnostic review approved. The complete
gate passed: 1,306 tests / 154 suites normally in 68.955 seconds; ThreadSanitizer
phases of 14 tests / 1 suite in 1.242 seconds and 1,292 tests / 154 suites in
114.920 seconds. The intentional known issue and existing exclusions are
unchanged; do not sum suite counts across phases. The public staged scan passed.
The private scan's first 20-second attempt timed out and was terminated; the
unchanged 120-second retry passed (6 patterns, 637 commits, 90 controls).

Named `privileged:self-test` and `privileged:network-spike:build` are currently
in progress, not recorded as passing. The lead records their outcome after
notification and verifies the frozen products/signature before handoff. No push
or merge occurred. Private logs, nonces, runtime paths and network details stay
outside tracked files.

Next only: after named validation and explicit fresh prerequisites/downtime
approval, the user retries `detach` with the new launcher, selecting
`--batches detach --online-preflight-confirmed` (Task equivalent:
`task privileged:network-spike:run BATCHES=detach ONLINE_PREFLIGHT_CONFIRMED=1`).
Do not repeat store-lifetime or run other batches implicitly. Read the retained
private logs directly; no console paste is needed. Preserve fresh-baseline,
guarded cleanup and independent final verification requirements. Do not interrupt
the user's working VPN/DNS or launch root automatically. All 8 milestone boxes
remain open; M1a and production split routing/scoped DNS remain incomplete.

PRD #5 waits for this PRD to merge.

### Checkpoint: 2026-10-20

This checkpoint supersedes the 2026-10-17 readiness statements above. The named
`privileged:self-test` and `privileged:network-spike:build` for `410d04f` did pass
after that checkpoint was written.

The user-operated detach-only retry with the logged launcher exited 70: the
worker reported `normalDetach` failing at stage `routeAdd` with POSIX errno 60
(ETIMEDOUT), not forced. Per-case cleanup completed and the independent overall
verification exited 0 (manifest resources absent, baseline restored). No detach
measurement was recorded.

Commit `7d36080` corrects the routing-socket acknowledgement: the socket now uses
protocol 0, because kernel source delivers a full-destination RTM_ADD echo as
protocol 0, which the former family-filtered socket never received. The
acknowledgement guards are unchanged; see `docs/network-measurement-spike.md`.
Independent review approved the patch. The same commit serializes the
launch-shim suite after a sampled ThreadSanitizer deadlock between a forking
test and a sibling holding the Objective-C runtime lock.

Validation on that tree: gate steps through `test` passed (1,306 tests / 154
suites). A low-priority ThreadSanitizer attempt was starved by concurrent host
load (time-limit failures, no sanitizer reports) and stopped; the rerun at normal
priority passed `test:tsan` (14 tests / 1 suite, then 1,292 tests / 154 suites,
the intentional known issue unchanged), `app:build`, `app:verifier-controls` and
`app:verify`. The focused spike self-test passed 79 tests / 9 suites plus the
native route controls. The private scan passed. Named `privileged:self-test` and
`privileged:network-spike:build` passed at `7d36080`, and the lane executable
passed strict signature verification. No push or merge occurred.

Next only: with fresh user-chosen downtime and preflight, the user retries
`detach` with `--batches detach --online-preflight-confirmed`. Do not rebuild the
lane products between this checkpoint and that run. All 8 milestone boxes remain
open.

### Checkpoint: 2026-10-22, first retry

This checkpoint supersedes the 2026-10-20 readiness statements above.

The user-operated detach-only retry at `c5ddb63` (macOS build `25G229`) exited 70.
Route installation now succeeds, which confirms `7d36080`. `normalDetach` emitted
`routePurged` for all four variants (`ipv4Host`, `ipv4Network`, `ipv6Host`,
`ipv6Network`) with an unchanged resolver baseline and zero capture counts. Per-case
cleanup completed and the independent overall verification exited 0 (manifest
resources absent, baseline restored).

The case still failed after its records: the worker exited 0, not forced, but
`departedCleanly` was false. After receiving `finished`, the supervisor set a socket
receive timeout before its EOF check. macOS rejects `setsockopt` with EINVAL once a
Unix stream peer has closed (`soisdisconnected` sets both shutdown flags; xnu
`sosetoptlock`), which was reproduced locally, so a fast worker exit was
misreported as a shutdown protocol failure. By the user's decision these records
are not accepted as measurement 6 evidence; only a clean rerun counts.

Commit `bf59b2f` adds a deadline-bounded `LaneMessage.requireEnd` that sets no
socket option and uses it in the supervisor. Unprivileged tests cover an
already-exited peer, an EOF after an empty poll slice, trailing bytes and a silent
peer. The root call site has no unprivileged test; the detach-only rerun is its
regression gate. Independent review found nothing blocking; its test suggestions
were applied. The complete gate passed: 1,309 tests / 154 suites, then
`test:tsan` with 14 tests / 1 suite and 1,295 tests / 154 suites (the intentional
known issue unchanged), `app:build`, `app:verifier-controls` and `app:verify`.
Named `privileged:self-test` and `privileged:network-spike:build` passed at
`bf59b2f`, and the lane executable passed strict signature verification. No push
or merge occurred.

Next only: with fresh user-chosen downtime and preflight, the user retries
`detach` with `--batches detach --online-preflight-confirmed`. Do not rebuild the
lane products between this checkpoint and that run. Measurement 6 also needs the
separate `helperKill` case. All 8 milestone boxes remain open.

### Current checkpoint: 2026-10-22, second retry

This checkpoint supersedes the first-retry readiness statements above.

The user-operated detach-only retry at `bb94015` (products from `bf59b2f`, macOS
build `25G229`) exited 70. The worker departed cleanly, which confirms `bf59b2f`.
`normalDetach` again emitted `routePurged` for all four variants with an unchanged
resolver baseline and zero capture counts. The first cleanup pass then failed before
baseline verification; the pass after `caseFailed` completed and verified, and the
independent overall verification exited 0 (manifest resources absent, baseline
restored). The worker failure record reported `parentError: unexpected`, which
`RootNetworkSpikeFailure.cleanup` mapped to at that build, as did a manifest
load or reap error in the same window; a kept resource is the likeliest reading,
not a proven one. Per-resource outcomes were not logged.

Leading hypothesis, from xnu source and not proven for this run: the route probe
sizes the `NET_RT_DUMP` sysctl and then fetches it; xnu adds no slack and returns
ENOMEM for a short buffer, so a table that grows between the calls reports the
route `unavailable`, which cleanup correctly preserves.

Commit `5de5687` adds 1/8 slack and re-sizing on ENOMEM (eight attempts, other
errors not retried), with native controls that model a growing table and fail
without the slack. When cleanup keeps a resource, both the per-case and
`helperKill` paths now print an allowlisted `cleanupResults` record (kind, fixture
prefix, phase, outcome and a bounded errno for unavailable observations), and the
cleanup failure has its own `cleanup` error ID. Independent review found nothing
blocking; its diagnostic and test-strength suggestions were applied. The complete
gate passed: 1,310 tests / 154 suites, then `test:tsan` with 14 tests / 1 suite and
1,296 tests / 154 suites (the intentional known issue unchanged), `app:build`,
`app:verifier-controls` and `app:verify`. The spike self-test passed 80 tests /
9 suites plus the native route controls. Named `privileged:self-test` and
`privileged:network-spike:build` passed at `5de5687`, and the lane executable passed
strict signature verification. No push or merge occurred.

Next only: with fresh user-chosen downtime and preflight, the user retries
`detach` with `--batches detach --online-preflight-confirmed`. Do not rebuild the
lane products between this checkpoint and that run. If cleanup fails again, read
the `cleanupResults` record before changing code. Measurement 6 also needs the
separate `helperKill` case. All 8 milestone boxes remain open.

## Latest detach retry and allocation diagnostics (2026-10-26)

The user-operated detach-only run at clean revision `8f51667` exited 70 before
emitting any measurement or `cleanupResults` record. Its bounded worker failure
reported `caseOperation` / `unexpected`, with a clean worker exit (not forced).
The recovery path completed cleanup and baseline verification. Independent overall
verification exited 0 with `manifest-resources-absent-and-baseline-restored`;
stdout/stderr capture was complete. This does not establish that the earlier
route-dump fix succeeded or that the prior cleanup failure recurred.

Follow-up read-only interface inspection found every unit from 256 through 383
occupied, exactly the spike selector's permitted range. Exhaustion throws
`InterfaceCaseFailure.noUnit` before interface mutation; it previously bypassed
the stage wrappers and mapped to `unexpected`. This matches the observed failure
shape, but occupancy at the exact run time was not captured, so the cause remains
a hypothesis. That initial inspection did not establish descriptor ownership.
Follow-up unprivileged kernel socket inspection attributed all 128 control
sockets in that range to the system Network Extension helper, with 255 tunnel
sockets attributed to that process in total. The kernel control unit is the
interface unit plus one. This is process attribution, not proof of current
ownership: Apple's `network_cmds/netstat.tproj/main.c` prints `so_last_pid` in the
`process:pid` column. That unprivileged snapshot did not identify current
privileged descriptor holders. Recent readable session logs did not resolve
the originating extension.

A subsequent user-operated read-only privileged descriptor inspection completed
with all command and capture statuses zero. It established that the system
Network Extension session manager (`nesessionmanager`), not `nehelper`, held
424 distinct tunnel-control descriptors, including every one of the 128 units
in the spike's permitted range. `nehelper` had no listed tunnel descriptors. The
active OpenConnect process held one separate tunnel outside that range. The
originating Network Extension and the reason those session-manager descriptors
remain open are still unidentified; this snapshot establishes current holders,
not whether each descriptor is stale or which client caused it to be retained.
A later accepted user-operated baseline snapshot on the same date recorded
443 tunnel interfaces and 434 distinct descriptors held by the same session
manager, ten more than the earlier inspection. All 128 spike units remained
occupied; the active OpenConnect process still held one separate tunnel. The
snapshot's interface set was unchanged across descriptor collection. This shows
net accumulation between observations, not which provider caused it.
The user then normally quit one disconnected VPN application. The first
post-quit snapshot was rejected because unrelated bridge and virtual-Ethernet
interfaces disappeared during collection; the tunnel-interface set itself was
unchanged within that rejected capture. The collector now authenticates before
the observation window, uses noninteractive authorization during observation,
and still rejects any interface-set change. Synthetic controls cover collection
order and rejection of unrelated interface churn.

The accepted post-quit snapshot recorded 447 tunnels, with 438 distinct tunnel
descriptors held by the same session manager. Compared with baseline, no tunnel
interfaces were removed and four were added; all 128 spike units remained
occupied. The selected application was no longer running and the separate
OpenConnect process remained present. This establishes that quitting the app
did not release the baseline tunnels, not when the four additions occurred or
whether that app caused the accumulation. Historical creation records date the
four additions to 18:05, 18:37, 19:05 and 19:10 (local time); the exact quit time
was not captured, so none is attributed to the quit. The comparison is retained
privately.
No service was restarted and no interface was removed. Historical readable
logs also show repeated session-manager interface creation before the latest
spike run: six distinct high-numbered interfaces were created between 06:32 and
09:33 on the run date. This establishes pre-existing interface creation, not the
cause of all retained descriptors. Multiple session-status and configuration
notifications appear around creation events; temporal proximity alone does not
identify the responsible extension. Narrow creation-window queries completed:
one earlier window returned no rows; two later windows show packet-tunnel IPC
establishment, system default-drop policy processing and new interface creation,
followed by notifications to multiple providers. These windows do not bind each
retained descriptor to its originating session or prove which component failed
to release it. The read-only pass is complete without a proven underlying cause;
further causal testing would require an approved controlled provider shutdown
or deeper privileged diagnostics, not another identical log query.

The selector is now exercised through its production path with synthetic
occupancy and reports `tunnelSelect` / `tunnelUnitsExhausted`. Controls cover full
exhaustion and first-free selection at the beginning, middle and end of the range;
framing tests verify the bounded diagnostic contains only allowlisted fields.
The range, ownership checks and fail-closed cleanup are unchanged. No foreign
interface was removed. Focused validation passed 81 tests / 9 suites and the
normal debug lane self-test. Removing the new error mapping made that native
control fail; restoring it passed. The initial complete gate stopped at
`test:tsan`: the normal suite passed 1,311 tests / 154 suites with the existing
known issue, and the isolated launch-shim TSan suite passed 14 tests / 1 suite.
The remaining TSan run failed with 14 issues (including the known issue),
including UI/runtime readiness timeouts and an integration-test missing temporary
profile-store file. Their cause is unconfirmed. An unchanged TSan rerun passed
the 14-test launch-shim suite again but failed the remaining 1,297 tests /
154 suites with 149 issues (including the known issue), including widespread
60-second test timeouts. No test deadlines were changed. At that checkpoint the
complete gate was not green; the later focused diagnosis and passing full gate
are recorded below. Both fail-fast invocations
stopped before the app/lane checks. Those checks passed separately:
`app:build`, `app:verifier-controls`, `app:verify`, the native route controls and
81 tests / 9 suites in `privileged:network-spike:self-test`,
`privileged:self-test`, and `privileged:network-spike:build`. The rebuilt named
lane passed strict signature verification. Public-content and patch-format
checks also passed. Those separate results did not override the then-red TSan
gate. The changes remain uncommitted. No privileged retry, commit, push or merge
was performed for this investigation.

### Independent review and revised recommendation

The accepted post-quit snapshot occupies every tunnel unit from 0 through 446,
with no gaps. Foreign interfaces do not occupy only the spike range; units above
and below it are occupied too. This is consistent with lowest-free allocation
and retention growing upward, not proof that any client targeted the spike
range or proof of the underlying leak's cause.

The tunnel-unit range is not only a selector preference: `256...383` is checked
by the spike manifest's interface-identity validator and by the separate root
driver protocol used in helper-kill testing. It is the test lane's own validated
resource limit, not an OS-imposed authorization boundary. A selector-only range
expansion would nevertheless be inconsistent with the privileged lane's accepted
resource contract. Any future change must cover the affected selectors,
validators, recovery paths and negative controls together.

The independent peer agreed to leave foreign interfaces and networking daemons
untouched but recommended a user-operated reboot instead of changing allocation
policy for a bounded M1a measurement. The lead accepts that simpler alternative.
The separate TSan gate has since passed. If the user chooses a reboot before
the next root window, verify the post-boot interface state and prerequisites
before testing. A reboot resets the retained kernel state, but normal system
services and providers may recreate interfaces; neither an entirely empty range
nor a fixed period of headroom is promised. This is a recommendation, not user
approval to reboot or rerun the privileged lane. The diagnostic-only changes
remain; no allocation policy was changed.

### Allocation window moved without reboot (2026-10-30)

A read-only check found 463 tunnel interfaces occupying units 0 through 462
contiguously (boot 2026-10-02), so `256...383` remained full and retention kept
growing. The user declined a reboot and approved the peer-reviewed alternative:

- Spike-owned tunnels allocate from `768...895`, inside production's range so
  production name validation still applies.
- Accepted tunnel identities (manifest, root driver snapshot, native route
  guard) span `256...1023`. Helper kill records a unit chosen by the production
  allocator, which may fall outside the spike window; old-window manifests stay
  recoverable. Ownership is still proven by exact unit and index checks.
- The native guard also refuses leading zeros, matching production names.
- `rootRouteCase` and `rootInterfaceCases` keep `256...383`; they run only
  under `--root-cases`, not on the M1a measurement path.

Controls cover window boundaries, exhaustion with free units outside the window,
driver snapshots at 383/463/768/1023 and refusal at 255/1024, old-window
manifest decoding and native name syntax. Reverting each of the three guards
made its control fail; each was restored. This unblocks allocation attempts
only; it does not establish that measurements 1-4 and 6-8 will pass.

### First run in the moved window (2026-10-30)

The user ran `task privileged:network-spike:run BATCHES=detach,helper-kill
ONLINE_PREFLIGHT_CONFIRMED=1` at clean revision `5b59f90` with system VPNs down.
The batch exited 70; independent verification exited 0 (manifest resources
absent, baseline restored).

- `normalDetach`: measured. All four variants (`ipv4Host`, `ipv4Network`,
  `ipv6Host`, `ipv6Network`) observed `routePurged`, resolver baseline
  unchanged, capture counters zero, cleanup and baseline verification complete.
  This is the detach half of measurement 6.
- `helperKill`: cleanup and baseline verification completed, then the entry
  failed with `lane-operation-failed:unexpected-error`, with no measurement or
  `cleanupResults` record.

Diagnosis, agreed with the peer reviewer from the code path: the spike parent
had not installed the Development runner's identity pins before calling
`rootHelperKillCase` (root-cases performed that initialization in its caller),
so `RunnerVerifier.installed()` threw an unlabelled error. Fix `5b276b5`: the case installs
the pins itself after root preflight (identical reinstall is a no-op), and
`laneFailureLabel` now names every `RunnerVerificationFailure` (status payload
dropped) and `NetworkSpikeOwnershipError` case, with controls. Removing a
mapping made the label control fail; it was restored. The installation path has
no unprivileged regression test; the live helper-kill retry is its check.

Gate on `5b276b5`: 1,445 normal tests, 14 plus 1,431 TSan tests, existing known
issue only, bundle verification passed. Peer review: APPROVE at `5b276b5`. The
rebuilt spike passed strict signature verification and the printer selected
only `helperKill` for `BATCHES=helper-kill`.

Next: with explicit approval and system VPNs down, the user runs
`task privileged:network-spike:run BATCHES=helper-kill
ONLINE_PREFLIGHT_CONFIRMED=1`. Acceptance of measurement 6 needs a helper-kill
measurement record, complete cleanup and passing independent verification. The
previous run's staged binaries under the lane's `bin.*` directory can be removed
afterwards. Measurements 1-4, 7 and 8 remain outstanding; all milestone boxes
stay open.

### Helper-kill run (2026-11-19)

With system VPNs and the local resolver-rewriting watch stopped, the user ran
`task privileged:network-spike:run BATCHES=helper-kill
ONLINE_PREFLIGHT_CONFIRMED=1` at revision `894069a` with no tracked changes (the
launcher recorded one unrelated untracked file; lane products built after
`5b276b5`; later commits are documentation only). macOS 27.2.1, build
`26B131`. The batch, the per-case cleanup and the independent overall
verification each exited 0.

- `helperKill`: measured. All four variants (`ipv4Host`, `ipv4Network`,
  `ipv6Host`, `ipv6Network`) observed `routePurged`, resolver baseline
  unchanged, interface set unchanged. This case runs no lookup capture, so its
zero capture and fixture counters are default fields, not traffic evidence.
  `helper-crash-retained-state` and `helper-kill-and-restart` passed.
- Session result `owned-state-and-resolver-baseline-restored`; independent
  verify `manifest-resources-absent-and-baseline-restored`.

Measurement 6 is recorded: tunnel interface routes are purged when the
interface detaches, both after a normal detach and after the helper is killed.
The two halves ran on different macOS builds (`25G229` and `26B131`), so the
next root session reruns `detach` on the current build alongside the remaining
batches; a contradicting result reopens the tunnel-route ownership decision.
Measurements 1-4, 7 and 8 remain outstanding; all milestone boxes stay open.

### Run 1 on the current build (2026-11-19)

The user ran the online batches `publication, positive, store-lifetime, detach,
lan-prefix, resolver-options, resolver-selection, negative-cache` in one
launcher invocation on macOS build `26B131`. Four attempts were needed; the first three stopped early:

- At `85fbf1d` the first API lookup failed with `channelTruncated`. A desktop
  UID gets `EPERM` from `proc_pidinfo(PROC_PIDTBSDINFO)` for a root process on
  this build, so the lookup client's parent check refused and the client exited
  without replying. Fixed at `f89e67e` (parent credentials from the kernel
  process table; departure classified by exit status). This was the first
  recorded root run to reach an API lookup.
- At `908a6f9` `dnsInterfaceScope` was refused at `routeAdd` with a bare
  `baseline` error; `cd33701` made the refusal report what it saw.
- At `cd33701` `nestedDomains` was refused: a kernel-cloned IPv4 host route to
  the second fixture server, scoped to the physical interface through the
  router (`up, gateway, host, wascloned, ifscope, ifref`). XNU keys scoped and
  unscoped routes separately, so `8b78527` ignores and counts exactly that
  shape; every other exact-prefix row still conflicts.

At `8b78527` all 13 cases ran; batch, cleanup and independent verification
exited 0. Twelve adds reported one ignored scoped clone each (`routeContext`).
Interpretation, agreed by lead and peer reviewer; `observed` means the harness
evidence gates passed, not that every adapter's reading is right:

| # | Supported by this run | Not established |
|---|---|---|
| 1 | Online, a `DNS` entity alone publishes a supplemental resolver; `getaddrinfo` and `dscacheutil` answers carry fixture receipts; primary service, default route and other routes unchanged. The minimal `IPv4` entity is not needed online; its variants report `routesChanged` | The offline publication cases |
| 2 | Answered half: a clean `getaddrinfo` primary reached the fixture with no matched physical UDP after a passing capture control | `dscacheutil` primary and every cached repeat (inconclusive); the failure matrix (run 2) |
| 3 | Omitted and empty `SearchDomains` both leave the match domain in the search list (`searchDomainPresent`) and short names resolve; clean `dscacheutil` shows the more specific domain wins and `SupplementalMatchOrders` reverses equal domains | Every `InterfaceName`-present window (inconclusive) |
| 4 | Nothing: every repeat-cache window is inconclusive, so the more-specific follow-ups lack their prerequisite | Whether a cached negative survives installing the resolver |
| 5 | Re-confirmed on `26B131`: after a same-session replacement, closing that session removes the key (it stayed temporary); after another session's replacement, the key remains after either session closes | Whether `SetValue` itself removes or re-creates the key: the case observes only after the close |
| 6 | Normal detach on `26B131` purges all four owned variants; with the helper-kill run, both halves are on the current build. The harness does not deliberately delete foreign scoped clones; the pre-add context does not show whether they outlived the detach | |
| 7 | While installed, the tunnel route is selected for the equal LAN prefix | Recovery after removal: `otherRouteSelected` can also come from a failed `route get` or missing parsed output, and both scoped variants are `routeObservationUnavailable` |

Harness issues found by this run, to resolve before the remaining runs:

1. `multiResolver` positive answers can be mislabeled `otherFailure`:
   `dns_query` returns a synthesized answer with QR clear (reproduced without
   root: `localhost.`, one answer, flags `0x0100`), which the reducer refuses.
   Its `otherFailure` records are not evidence of resolver failure.
2. Many windows carry exactly three critical `dnsQuestion` rejects aimed at the
   fixture. That category collapses every question-parse error before nonce
   matching, so the cause (underscore labels, compression, EDNS or header
   constraints, or unrelated traffic) is not visible. This is a diagnostic gap,
   not a proven parser defect; the verdicts stay inconclusive until the parse
   reason, query type and attribution are reported.
3. In the LAN case a failed `route get` or missing parsed output can be
   reported as `otherRouteSelected`; this run does not distinguish which
   occurred.

Measurements 5 and 6 are recorded. Measurement 1 is recorded for the online
case. Measurements 2-4, 7 and 8 and the offline part of 1 remain; all
milestone boxes stay open.

### Run 1b: rerun after the harness fixes (2026-11-20)

The user reran `publication, positive, lan-prefix, resolver-options,
resolver-selection, negative-cache` at `b8092fa` (products from `1747971`).
The first attempt is discarded: a standalone VPN client was connected, and the
preflight, which only reads the system VPN list, let it pass. `cf7fe13`
refuses a live `openconnect` or `openvpn` executable. The clean attempt ran
every case; batch, cleanup and verification exited 0, with 231 records
`observed` and 25 `inconclusive`.

- Issue 2: of the 25, 19 lookup windows were invalidated directly, each by
  exactly three critical fixture rejects, all `{ptr, underscoreLabel, nonce
  absent}`; 4 `cachedNegative` follow-ups failed their prerequisite; 2 are the
  LAN windows below. The retained buckets are consistent with DNS-SD domain
  enumeration (RFC 6763 section 11, `b|db|r|dr|lb._dns-sd._udp.<domain>`) sent
  to a newly published resolver, but do not establish full names or the
  sending process; a rerun with the classifier below confirms or refutes it.
  The fixture now counts a strictly valid IN PTR enumeration query that does
  not carry the lookup nonce as a separate, non-critical `serviceDiscovery`
  ignore and never answers it; every other malformed or underscore question
  stays critical. If confirmed, scoped resolvers the helper publishes will
  receive these queries.
- `cachedNegative`/`bindBypass` also fails its own seed prerequisite (no
  fixture receipt), so its follow-up stays inconclusive after this change.
- Issue 3 is not settled. Both scoped LAN lookups found no interface and the
  connected-route check reported absent before and after removal, but the
  harness keeps no raw route output, so a missing connected route and a
  misread one are indistinguishable. The next LAN run needs bounded
  exact-prefix summaries, `route get` status, the fake-Ethernet address result
  (`0` or tolerated `EEXIST`), interface flags and mask, and a control without
  the equal tunnel prefix.

These verdicts stay as recorded; measurements 2-4 are read only from a rerun
with the fixture change.

### Run 1c: rerun with the service-discovery classifier (2026-11-20)

At `3b3a8a1`, with the spike rebuilt by `privileged:network-spike:build`, the
same batches ran clean: batch, cleanup and verification
exited 0, no standalone VPN client was live, 250 records `observed` and 6
`inconclusive`. An earlier attempt was refused at entry before any network
change because the lane had been built by the general lane build, which signs
with `get-task-allow`; the spike's entitlement check refused it as intended.

The fixture counted 60 `serviceDiscovery` queries (three in each of 20
windows) and no critical fixture rejects in any lookup window. Every one
passed the strict structural check for an IN PTR `b|db|r|dr|lb._dns-sd._udp.`
enumeration name without the lookup nonce; the sending process is still not
established.

| # | Supported by this run | Not established |
|---|---|---|
| 2 | Answered half: `getaddrinfo`, `dscacheutil` and `multiResolver` primaries all reach the fixture with no matched physical UDP after a clean capture control; the `bindBypass` control leaves through the physical path. Repeating the same name without a flush answers positively with no fixture receipt, consistent with a cached answer | Cache attribution: the repeats stay `inconclusive` by the harness rule (a positive answer without a receipt cannot be attributed); the failure matrix (run 2) |
| 3 | `getaddrinfo`, `dscacheutil` and `multiResolver`: omitted and empty `SearchDomains` leave short names resolving through the match domain; an `InterfaceName`-present entry still selects its resolver; the more specific domain wins; `SupplementalMatchOrders` reverses equal domains | |
| 4 | `getaddrinfo`, `dscacheutil` and `multiResolver`: a negative answer reaches the fixture and its repeat returns the same negative with no receipt. After a more specific resolver is installed, the same name resolves through it without a flush: in this controlled transition the seeded negative did not prevent resolution | Cache eviction itself; public (non-fixture) cached negatives; the `bindBypass` follow-up (its seed has no fixture receipt by design) |
| 7 | Unchanged from Run 1b | Unchanged: needs the diagnostic run described there |

Measurements 2 (answered half), 3 and 4 are recorded. The failure matrix
(run 2), measurements 7 and 8 and the offline part of 1 remain; all
milestone boxes stay open.

### Run 2: failure matrix (2026-11-20)

At `3b3a8a1` the user ran `silent, failure, negative, unreachable,
truncation`. Batch, cleanup and verification exited 0: 180 records
`observed`, 24 `inconclusive`, no critical fixture rejects or capture
invalidations, 312 `serviceDiscovery` queries counted. Results below are for
`getaddrinfo`, `dscacheutil` and `multiResolver`; every `bindBypass` primary
and repeat is `inconclusive` because its seed has no fixture receipt by
design (its control and seed records are observed).

| Case | Supported by this run | Not established |
|---|---|---|
| Silent server | Retries reach only the fixture (5/11/5 receipts, no matched physical query); `getaddrinfo` returns `noSuchHost` and `multiResolver` `temporaryFailure` after about 30 s; `dscacheutil` reaches the 60 s harness deadline. A repeat sends new queries | That silent failures are never cached; that `noSuchHost` reflects an actual NXDOMAIN |
| SERVFAIL | The initial lookup reaches the fixture (1/2/1 receipts), then fails, no matched physical query. The repeat returns the same outcome with no receipt | Whether that is a cached SERVFAIL or resolver/server-health suppression (repeats stay `inconclusive`) |
| NXDOMAIN | Same shape; the repeat returns the same negative with no receipt, consistent with negative caching | Cache attribution |
| Unreachable server | With the route to the server present, the shape matches the silent case. After that route is withdrawn (`withoutServerRoute`), the fixture receives nothing and 5/11/5 outgoing UDP/53 packets carrying the lookup nonce and the private domain suffix leave by the physical path. `dscacheutil`'s repeat and route-withdrawal windows reach the 60 s deadline and stay `inconclusive` as API results; its 11 packets remain valid exposure evidence | Destination addresses or responses of those packets (the counters record neither), so not proven public-DNS fallback or a public answer; `dscacheutil`'s outcome in those windows |
| UDP truncation | A truncated answer is followed by TCP SYNs to the fixture through the tunnel (20/45/20 packets including retries); no physical TCP SYNs are recorded. `dscacheutil`'s repeat reaches the 60 s deadline and stays `inconclusive` | Completed TCP DNS fallback (the fixture never accepts TCP); `dscacheutil`'s repeat outcome |

Product consequence, a lifetime path-confinement invariant: a published
scoped resolver must stay reachable only through its tunnel for as long as it
is published. Planned teardown removes the resolver entries before withdrawing
their routes; unexpected route or interface loss needs its own immediate
handling, since a delayed reconcile leaves the demonstrated exposure window. A
reject route for resolver addresses is an unmeasured candidate, not a proven
mitigation.

Measurement 2 is recorded, with the qualifications above. Measurements 7 and
8 and the offline part of 1 remain; all milestone boxes stay open.

### Measurement 7: equal LAN prefix with the diagnostic (2026-11-20)

At `e75ec4b` the user ran `lan-prefix`. Batch, cleanup and verification
exited 0; all 12 records are `observed`, and each window's `lanContext`
shows both fake-Ethernet interfaces up and running, the LAN address with a
24-bit mask, and a parsed routing table.

| Window | Observed |
|---|---|
| Tunnel route for 192.0.2.0/24 installed, then the LAN address 192.0.2.20/24 assigned | The address is assigned (`SIOCAIFADDR` returned 0), but no connected LAN route is observed: the only row at the prefix is the tunnel's. An unscoped lookup selects the tunnel; a lookup scoped to the LAN interface returns ESRCH |
| Tunnel route removed | Still no connected route; an unscoped lookup selects a route on another interface, the scoped lookup returns ESRCH. No automatic restoration was observed in this window |
| LAN address removed (verified absent) and re-added | The connected route is installed on the LAN interface and both lookups select it |

Product consequence, for this fake-Ethernet fixture and the tunnel-first
order (the kernel mechanism and physical LANs are not established): a
tunnel-first equal-prefix collision left the LAN without an observed
connected route despite successful address assignment. Withdrawing the
tunnel route alone did not restore it in this run; verified address removal
and reassignment did. Initial LAN filtering and later route withdrawal
therefore cannot be assumed to handle a LAN that appears with the same
prefix as an installed tunnel route; when the LAN prefix contains a more
specific tunnel prefix, withdrawing the tunnel route restored LAN selection
at once, and a covering route did
not displace the LAN (measurement 7b). A monitor can detect and react after assignment but cannot alone
guarantee prevention; prevention and recovery are unresolved design work,
and real-interface reassignment is not prescribed by this evidence.

Not established: covering or more specific tunnel routes, IPv6, the
assign-first order, delayed convergence, alternative recovery methods,
DHCP-driven reassignment, real Wi-Fi or Ethernet interfaces. Later, Run B
(2026-12-01, `lan-prefix-7b`) covered the assign-first order and covering
and more specific tunnel prefixes on the IPv4 fixture; see "Measurement 7b"
below. IPv6 and real interfaces stay unmeasured, and measurement 7's
prevention and recovery design stays open.

Measurement 7 is recorded for this fixture and order. Measurement 8 and the
offline part of 1 remained at this point (measurement 8 is recorded under
External facts since 2026-12-01); all milestone boxes stay open.

### Measurement 7b: LAN collisions in both orders and three overlaps (2026-12-01)

Run B at `b443b5f` on macOS build `26B131` ran `lan-prefix-7b` (design in
`docs/network-measurement-spike.md`, "LAN prefix collisions"). All six
cases completed: 243 records, every one `observed` with `measured`
confidence; no critical fixture rejects, dropped or uninspectable packets
or interface-set changes, and no resolver baseline change. In every case
both fake-Ethernet interfaces were up and running, the LAN address was
assigned (status 0) with the case's mask, and the final control removed it,
verified it absent and re-added it. The per-case baseline verification and
the run's overall verification (`network-spike`,
`owned-state-and-resolver-baseline-restored`) passed.

Fixture: tunnel host 192.0.2.10, LAN address 192.0.2.20. Probes: 192.0.2.30
(inside every tested prefix) and 192.0.2.130 (inside the /24, outside the
/25). "U" is the unscoped lookup, "S" the lookup scoped to the LAN
interface, "ESRCH" a scoped lookup that found no route; "other" is a route
on an interface outside the fixture. The source address a connected UDP
socket would use matched the interface U selected in every sample. Settle
windows were sampled at 0, 1, 3 and 10 s; every sample in a window agreed,
so each cell holds for all four.

| Case (LAN, tunnel route, order) | Before the collision | After the collision (0 to 10 s) | After withdrawal (0 to 10 s) | After reassignment |
|---|---|---|---|---|
| `lanEqualAssignFirst` (/24, /24, address first) | Connected route present; .30 and .130: U and S select the LAN | The tunnel route add is refused with `EEXIST` (17); connected route present; both probes U and S on the LAN | Nothing to withdraw; unchanged | Connected route present; LAN selected |
| `lanEqualTunnelFirst` (/24, /24, route first) | Tunnel route installed; no connected route; U selects the tunnel, S returns ESRCH | Address assigned, connected route absent in every sample; both probes U on the tunnel, S ESRCH | Connected route still absent in every sample; both probes U on other, S ESRCH | Connected route present; LAN selected (measurement 7's result, repeated) |
| `lanCoveringAssignFirst` (/25, /24, address first) | Connected /25 present; .30 U and S on the LAN; .130 U on other, S ESRCH | Tunnel /24 installed beside the connected /25; .30 U and S on the LAN; .130 U on the tunnel, S ESRCH | .30 on the LAN; .130 U back on other, S ESRCH | Connected /25 present; .30 on the LAN |
| `lanCoveringTunnelFirst` (/25, /24, route first) | Tunnel /24 installed; no connected route; both probes U on the tunnel, S ESRCH | Connected /25 present from the first sample; .30 U and S on the LAN; .130 U on the tunnel, S ESRCH | .30 on the LAN; .130 U on other, S ESRCH | Connected /25 present; .30 on the LAN |
| `lanSpecificAssignFirst` (/24, /25, address first) | Connected /24 present; both probes U and S on the LAN | Tunnel /25 installed beside the connected /24; .30 U on the tunnel, S ESRCH; .130 U and S on the LAN | From the first sample: both probes U and S on the LAN | Connected /24 present; LAN selected |
| `lanSpecificTunnelFirst` (/24, /25, route first) | Tunnel /25 installed; no connected route; .30 U on the tunnel, S ESRCH; .130 U on other, S ESRCH | Connected /24 present from the first sample; .30 U on the tunnel, S ESRCH; .130 U and S on the LAN | From the first sample: both probes U and S on the LAN | Connected /24 present; LAN selected |

Product consequence, for this fake-Ethernet fixture (route and source
selection only; no packet was sent to the LAN, so delivery and real LANs are
not established):

- Only the equal key, with the tunnel route first, suppressed the LAN's
  connected route. It stayed absent for 10 s after the collision and for
  10 s after the tunnel route was withdrawn; only removing and re-adding
  the LAN address restored it. In the other order the kernel refused the
  tunnel route with `EEXIST`, which the product's local-network skip
  already avoids.
- A covering tunnel route never displaced the LAN's connected route: the
  LAN kept its own range in both orders, and only addresses outside the
  LAN (192.0.2.130) used the tunnel.
- A more specific tunnel route captured its addresses from the LAN in both
  orders, unscoped and scoped (the scoped lookup found no route rather
  than falling back to the LAN's /24). Withdrawing it restored LAN
  selection at the first sample.
- So withdrawal is a sufficient recovery when the LAN prefix contains a
  more specific tunnel prefix, and is not needed for a covering one, but it
  is not sufficient for an equal key installed before the LAN appeared.
  Preventing or recovering that case remains unresolved design work; this
  evidence does not prescribe real-interface address reassignment.

Not established: IPv6, real Wi-Fi or Ethernet interfaces, DHCP-driven
assignment, delivery to LAN hosts, convergence after 10 s, any recovery
other than withdrawal and the final address reassignment, and the kernel
mechanism behind the equal-key suppression.

### Measurement 7c: split tunnel halves against an equal LAN (2026-12-11)

Purpose: test splitting an installed pushed prefix into two tunnel halves
as a mitigation for a LAN that appears after installation with the same
prefix (decision log, 2026-12-02). It is not an alternative to the
install-time rule: a LAN known when the tunnel routes are installed still
takes precedence and its equal prefix is skipped. Same fixture as 7b
(fixture tunnel at 192.0.2.10, paired fake-Ethernet LAN at 192.0.2.20), IPv4
only. 7b's lookups use the fixed hosts 192.0.2.30 (lower /25) and
192.0.2.130 (upper /25); probes use a fresh address in each half per sample
(192.0.2.40 onwards and 192.0.2.168 onwards). Batch `lan-prefix-7c`; the lane and its records are in
`docs/network-measurement-spike.md` ("LAN split halves (measurement 7c)").

| Case | LAN address | Tunnel routes | Order |
|---|---|---|---|
| `lanProbeTunnelControl` | none | 192.0.2.0/24 | route only (tunnel receipt control) |
| `lanProbeLANControl` | 192.0.2.20/24 | none | address only (LAN ARP control) |
| `lanUnsplitAssignFirst` | 192.0.2.20/24 | 192.0.2.0/24 | address, then route (7b's equal case, with delivery probes) |
| `lanUnsplitTunnelFirst` | 192.0.2.20/24 | 192.0.2.0/24 | route, then address |
| `lanSplitAssignFirst` | 192.0.2.20/24 | 192.0.2.0/25 and 192.0.2.128/25 | address, then both halves |
| `lanSplitTunnelFirst` | 192.0.2.20/24 | 192.0.2.0/25 and 192.0.2.128/25 | both halves, then address |
| `lanSplitExactChildTunnelFirst` (control) | 192.0.2.20/25 | 192.0.2.0/25 and 192.0.2.128/25 | both halves, then address (the LAN equals one child) |

Windows: before the collision; after the collision (settle samples at 0, 1,
3 and 10 s); after withdrawing the lower half; after withdrawing the upper
half (the unsplit cases have one withdrawal window); and the final address
reassignment control. In each sample: whether the connected /24 (or the
control's /25) exists on the LAN interface while the children are
installed; for both fixed hosts, unscoped and LAN-scoped route selection
and source selection; and, for one fresh address in each half, the
selection just before the send and where one nonce datagram goes. A tunnel receipt and a LAN
receipt are recorded separately from an ARP request: an ARP request for a
probe address on the LAN's paired interface shows only that the stack tried
neighbour resolution (`lanARPObserved`); `deliveredLAN` is reserved for a
matching nonce UDP frame captured at the peer. No static neighbour entry is
used in this matrix. Positive controls for both paths must pass before a
missing receipt is interpreted: two control cases run first (tunnel route
only: tunnel receipt; LAN only: an ARP request at the peer), and each case's
before-collision window repeats the control for its first resource. A
datagram is sent only when the unscoped selection, checked immediately
before the send, is a fixture-owned interface, and only while a
matching-nonce capture covers every up non-fixture interface (point-to-point
ones such as other VPN tunnels included; loopback is covered by checking that
no probe address is a local address); otherwise the send is skipped and
recorded. Coverage needs a working capture and a supported decoder for each
interface's link type. Inventory snapshots taken before and after each probe
must match, or the window is inconclusive; an interface that appears and
disappears between the snapshots is missed. Any captured probe egress fails
the case. The route check and the capture reduce and detect the risk; a
route can still change between the lookup and the send. Records are
observations; fixture health or a failed positive control makes one
inconclusive. The assign-first cases are kernel comparisons only: the
product skips a prefix equal to a LAN known at install time and would never
install it.

Cold and warm paths: a host entry for an address (such as a clone left on
the LAN by an earlier send, lookup or connect) is more specific than either
tunnel half and decides that address's selection. The lane leaves such
entries alone. Each probe goes to an address the case never used before, and
a host entry found for it in a complete table dump just before the send
marks the probe warm and its receipt inconclusive. A fixed host with a host
entry has its selection marked as warm-path evidence. The connected route
and both halves are read from every sample's dump. Fresh addresses also
avoid the stack's per-address ARP back-off. A send follows only an intact
pre-send drain with no earlier nonce on a watched interface; every probe is
observed for its full receipt window, and one more window, with coverage
checked around it and late tunnel receipts counted, follows the case's last
probe. Receipts are held and graded only after that window, so a dirty
close (including a nonce receipt that arrived late in any window)
invalidates them and the control; late ARP retries are recorded and
allowed. A control case publishes a pass only when that window was clean.
After a leak the window's remaining half is recorded as skipped, nothing
more is sent, and the case fails. A probe seen by both the tunnel and the LAN path is
recorded as conflicting: inconclusive, and never a control pass.

If frame delivery on the LAN path is needed, it is a separate repeat with an
ARP-capable peer, outside this matrix.

Questions it answers: does a connected /24 survive two installed tunnel /25s
in either order; does each half route, source and deliver through the
tunnel while installed, and reach the LAN path (an ARP request at the peer)
after its own withdrawal; does withdrawing one half leave the other half's
behaviour unchanged; and does the exact-child control reproduce 7b's
equal-key suppression for that half.

Not covered: IPv6, real interfaces, DHCP, product planner behaviour (the
child-key conflict, route cap and rollback tests are planner work, not lane
work).

#### Measurement 7c results (2026-12-11)

The user ran `lan-prefix-7c` at `5209271` (clean tree) on macOS build
`26B131` in an unattended session. The launcher, the batch and the
independent verification each exited 0. All seven cases completed: 510
observation records, 466 `observed` and 44 `inconclusive`, all with
`measured` confidence; no critical fixture rejects, dropped or
uninspectable packets, interface-set changes, resolver baseline changes or
probe egress leaks. Both control cases published `probeControlPassed`
(tunnel receipt; an ARP request at the peer), every case closed with
`probeFinalWindowClean` (no late or conflicting receipts), and every probe
that was sent got its receipt on the path its pre-send selection named; no
fresh probe was warm. The per-case baseline verification, the run's overall
verification (`network-spike`, `owned-state-and-resolver-baseline-restored`),
the separate verify (`network-spike-verify`,
`manifest-resources-absent-and-baseline-restored`) and the session's own
route, interface and resolver snapshots taken around the batch all showed
the baseline restored.

The 44 inconclusive records are all fixed-host `lanSelected` records
(unscoped and scoped) taken while 192.0.2.30 had a host entry, which the
lane grades as warm-path evidence by design: 16 in `lanUnsplitAssignFirst`
(collision and withdrawal windows) and 14 each in `lanSplitAssignFirst` and
`lanSplitTunnelFirst` (from the second lower-withdrawal sample on). The cold
fresh probes in the same samples agree with them.

Notation as in 7b ("U", "S", "ESRCH", "other"), for both fixed hosts.
"Lower probe" and "upper probe" are the fresh addresses in each half;
"tunnel receipt" is `deliveredTunnel`, "ARP" is `lanARPObserved` and
"skipped" is `probeSkippedNotFixture` (the selection was not a fixture
interface, so nothing was sent). The source address matched the interface U
selected in every sample, and every sample in a window (0, 1, 3 and 10 s)
agreed, so each cell holds for all four.

| Case | Before the collision | After the collision (0 to 10 s) | After withdrawal (0 to 10 s) | After reassignment |
|---|---|---|---|---|
| `lanProbeTunnelControl` | Tunnel /24 installed; no connected route; U on the tunnel, S ESRCH; both probes tunnel receipt | (no collision step) | U on other, S ESRCH; both probes skipped | (none) |
| `lanProbeLANControl` | Connected /24 present; U and S on the LAN; both probes ARP | (none) | (none) | (none) |
| `lanUnsplitAssignFirst` | Connected /24 present; U and S on the LAN; both probes ARP | Tunnel /24 add refused with `EEXIST` (17); connected route present; U and S on the LAN (.30 warm, inconclusive); both probes ARP | Nothing to withdraw; unchanged | Connected /24 present; LAN selected; both probes ARP |
| `lanUnsplitTunnelFirst` | Tunnel /24 installed; no connected route; U on the tunnel, S ESRCH; both probes tunnel receipt | Address assigned (status 0); connected route absent in every sample; U on the tunnel, S ESRCH; both probes tunnel receipt | Connected route still absent in every sample; U on other, S ESRCH; both probes skipped | Connected /24 present; LAN selected; both probes ARP |
| `lanSplitAssignFirst` | Connected /24 present; U and S on the LAN; both probes ARP | Both halves installed (status 0 each); connected /24 present in every sample; U on the tunnel, S ESRCH; both probes tunnel receipt | Lower half withdrawn: from the first sample .30 U and S on the LAN, lower probe ARP; .130 U on the tunnel, S ESRCH, upper probe tunnel receipt. Upper half withdrawn: from the first sample both on the LAN, both probes ARP. Connected /24 present throughout | Connected /24 present; LAN selected; both probes ARP |
| `lanSplitTunnelFirst` | Both halves installed; no connected route; U on the tunnel, S ESRCH; both probes tunnel receipt | Address assigned (status 0); connected /24 present from the first sample; U on the tunnel, S ESRCH; both probes tunnel receipt | As `lanSplitAssignFirst` | Connected /24 present; LAN selected; both probes ARP |
| `lanSplitExactChildTunnelFirst` (LAN /25) | Both halves installed; no connected route; U on the tunnel, S ESRCH; both probes tunnel receipt | Address 192.0.2.20/25 assigned (status 0); connected /25 absent in every sample; U on the tunnel, S ESRCH; both probes tunnel receipt | Lower half withdrawn: connected /25 still absent; .30 U on other, S ESRCH, lower probe skipped; .130 and the upper probe still on the tunnel (receipt). Upper half withdrawn: connected /25 still absent; both U on other, S ESRCH; both probes skipped | Connected /25 present; .30 U and S on the LAN, lower probe ARP; .130 U on other, S ESRCH, upper probe skipped (outside the /25) |

Product consequence, for this fake-Ethernet fixture (route selection, source
selection, tunnel receipt and ARP at the peer; no LAN host answered, so
frame delivery to a LAN host is not established):

- Splitting removes the equal key. With two tunnel /25s the LAN's connected
  /24 was installed in both orders and stayed present, whereas the unsplit
  tunnel-first case repeated measurement 7: its connected route stayed
  absent through the collision and the withdrawal windows and returned only
  after the address was removed and re-added. With delivery probes added,
  that case also showed the LAN's addresses selecting a non-fixture route
  ("other") after withdrawal, so the lane sent nothing there.
- While both halves are installed they capture the whole LAN range: both
  fixed hosts selected the tunnel route and source, every fresh probe was
  received on the tunnel, and the LAN-scoped lookup found no route even
  with the connected /24 present. Splitting does not give the LAN
  precedence; it keeps the recovery cheap.
- Withdrawing a half restored LAN selection for that half from the first
  sample, and in this fixture fresh probes to it produced ARP at the peer;
  the other half's tunnel selection and receipts were unchanged. With
  halves installed, withdrawal is a sufficient recovery of LAN selection,
  as for 7b's more specific tunnel prefix. Delivery to a LAN host remains
  unverified.
- The exact-child control reproduced the equal-key suppression one level
  down: a LAN equal to one half lost its connected route, which did not
  return after both withdrawals, only after the address was re-added.
  Splitting moves the hazard to a LAN whose prefix equals a child.
- On these results splitting was rejected on 2026-12-13, also for a LAN
  that appears after installation (decision log).

Not established: IPv6, real Wi-Fi or Ethernet interfaces, DHCP-driven
assignment, frame delivery to a LAN host, convergence after 10 s, product
planner behaviour, and the kernel mechanism behind the equal-key
suppression.

### Measurement 9: scoped resolver confinement (2026-11-21)

At `b60bc73` the user ran `confinement` (UDP only). Batch, cleanup and
verification exited 0: 551 records `observed`, 45 `inconclusive`, no critical
fixture rejects, dropped or uninspectable packets, interface-set changes or
TCP SYNs. Every seed through `getaddrinfo`, `dscacheutil` and `multiResolver`
reached the fixture and got a second-server answer, except two unscoped
control seeds (`getaddrinfo` in the IPv4 withdrawal case, `dscacheutil` in the
IPv6 withdrawal case) that reached their ten-second deadline with no receipt.
Every `bindBypass` fault verdict is `confinementUndetermined`, as designed.

| Case | getaddrinfo | dscacheutil | multiResolver |
|---|---|---|---|
| Server route withdrawn, IPv4 | `notConfined` (5 matched physical queries) | `notConfined` (11; deadline) | `notConfined` (5) |
| Tunnel detached, IPv4 | `notConfined` (5) | `notConfined` (11; deadline) | `notConfined` (5) |
| Server route withdrawn, IPv6 | `confinementUndetermined` (0) | `confinementUndetermined` (0) | `confinementUndetermined` (0) |
| Tunnel detached, IPv6 | `confinementUndetermined` (0) | `confinementUndetermined` (0) | `confinementUndetermined` (0) |

- IPv4, for `getaddrinfo`, `dscacheutil` and `multiResolver`: the exact
  scoped key, `InterfaceName` included, matched its written value at the reads
  before and after every fault lookup, and the lookup's match-domain queries
  left by the physical path. The unscoped controls leaked the same counts. The
  counters record no destination, so whether those queries were retries to the
  original server or a fallback to another resolver is not established.
- IPv6, for the same three APIs: neither phase leaked and the fixture
  received nothing (`bindBypass`, which does not use the published entry,
  sent physical queries in both phases). The leak control failed, so every
  IPv6 verdict is undetermined; this run does not explain why the control did
  not leak.
- Scope rendering stays unobserved. Every bracket read reported
  `resolverAbsent` for a block naming the fixture tunnel's exact `if_index`
  line, in both IPv4 and IPv6 scoped phases. The seed and the later poll match
  on domain and server only, so the run never showed configd rendering the
  entry as scoped, before or after the fault. Whether configd ignored the
  attribute or rendered it in another form is not established; the
  `notConfined` verdicts rest on the raw key, as defined.
- Publisher closed (descriptive; store session closed with the tunnel up): the
  key was absent at the immediate read in three of four API windows and at a
  read about 650 ms after the close in all four. That is observed key absence
  only, not disconnect behaviour or resolver convergence. Both lookups after
  the close returned no address within about 100 ms with one or two matched
  physical queries; the outcome does not establish NXDOMAIN or a destination.
- Replacement (descriptive): remove-then-add leaves a window in which the
  name's queries go out the physical path (one or two matched queries, no
  address returned). With an overlapping identical key, `scutil --dns` shows
  multiple matching blocks, and every sampled lookup through the three system
  APIs is answered by the fixture with no physical query; removing the older
  key keeps that for the next sample. Sampling does not establish
  uninterrupted selection, and a changed server or domain was not tested. One
  API window's single snapshots lagged one step (present after the removal,
  absent after the add) while its lookups matched the store change.
- Fresh query nonces prevent exact-name replay between lookups, not every
  cached failure or resolver-health suppression.

Product consequence: for the three system APIs over UDP, `InterfaceName` in
the product-shaped `DNS` entity does not confine IPv4 match-domain queries when
the server route is withdrawn or the tunnel detaches, so it is not the
fail-closed mechanism. The lifetime path-confinement invariant from Run 2
stands, and unexpected route or interface loss still needs a mechanism that
holds without a reaction. A reject or blackhole route for the resolver server
addresses that outlives the tunnel route is a separate candidate experiment;
it must validate the whole covered prefix, including any neighbouring address,
and must not assume a scoped guard works. It needs its own measurement before
any resolver publisher lands. For a DNS-only replacement, an overlapping second
key is the preferred design, pending tests of uninterrupted selection and of
changed servers or domains; remove-then-add showed a physical-path window.

Not established: IPv6, TCP, query destinations, resolver behaviour after a
real disconnect, whether any other entry shape (for example a service with an
`IPv4` entity on the tunnel) is honoured as scoped, and how configd renders a
scoped supplemental resolver.

Measurement 9 is recorded for IPv4 and the descriptive cases; its IPv6 half
stays open. Measurement 8 and the offline part of 1 remained at this point
(measurement 8 is recorded under External facts since 2026-12-01); all
milestone boxes stay open.

### Measurement 9b: trusted scoped resolver confinement (2026-11-21)

At `1a341bb` the user ran `trusted-confinement` (UDP only). Batch, cleanup and
verification exited 0: 456 records `observed`, 40 `inconclusive`, no dropped
or uninspectable packets, interface-set changes or TCP SYNs. Through the three
system APIs no matched physical query went to a destination outside the four
fixture server addresses; `bindBypass` sent one such query in each of its
lookup windows, IPv6-labelled cases included. Every scoped and
unscoped seed rendered as expected before its fault: the trusted entry with the
fixture tunnel's exact `if_index` line, and the control with no `if_index`
line and no block naming the tunnel. Every `bindBypass` verdict is
`confinementUndetermined`, as designed.

| Case | getaddrinfo | dscacheutil | multiResolver |
|---|---|---|---|
| Server route withdrawn, IPv4 | `udpConfined` (0; control 5) | `confinementUndetermined` (0, deadline; control 11) | `confinementUndetermined` (0; control 5) |
| Tunnel detached, IPv4 | `notConfined` (5) | `notConfined` (11; deadline) | `notConfined` (5) |
| Server route withdrawn, IPv6 | `confinementUndetermined` (0) | `confinementUndetermined` (0) | `confinementUndetermined` (0) |
| Tunnel detached, IPv6 | `confinementUndetermined` (0) | `confinementUndetermined` (0) | `confinementUndetermined` (0) |

- Server route withdrawn, IPv4: the key and the scoped rendering held around
  every fault lookup, and complete route snapshots before and after each
  lookup showed no tunnel path to the server (the scoped lookup found no
  route; the unscoped lookup selected another interface). None of the three
  system APIs sent a matched query out the physical path in the scoped fault
  window; the unscoped controls leaked 5, 11 and 5. `getaddrinfo` is
  `udpConfined` in this measured UDP window, not a
  general confinement guarantee. For `multiResolver` and `dscacheutil` the
  scoped seed reached the fixture and got its answer, but the seed window
  drew one critical fixture reject (an SVCB query with an underscore label
  that carried no nonce), which makes the seed record inconclusive, so the
  valid-seed prerequisite fails; their later fault windows had no critical
  rejects. `dscacheutil` also fails `lookupCompleted`: its fault lookup reached
  the 60 s deadline. The query's name was not recorded, so its identity is
  unknown.
- Tunnel detached, IPv4: the trusted key and its scoped rendering stayed
  present around the fault lookup, the interface was gone and its routes
  purged, and the scoped and unscoped phases leaked the same counts through
  the three system APIs, to destinations within the four fixture server
  addresses. The counter groups both servers and both families, so the
  configured server and retry versus fallback are not established. The
  trusted-entry candidate failed the detach confinement test; how configd or
  the resolver handled the trust marker was not measured.
- IPv6: no matched physical query through the three system APIs in any
  phase, so the leak controls failed and every verdict is undetermined. At
  both snapshot points after the fault, the unscoped route lookup for the IPv6
  fixture server found no route; the complete cover snapshots counted no
  unscoped covering route and seven scoped ones on other interfaces.
  IPv6 stays open.
- Lookup outcomes under confinement: `getaddrinfo` returned no such host after
  about 30 s, `multiResolver` a temporary failure after about 30 s, and
  `dscacheutil` reached its 60 s deadline.

Product consequence: in this run a trusted scoped entry kept IPv4 UDP queries
from `getaddrinfo` off the physical path when the server route was withdrawn,
but no system API stayed confined when the tunnel
interface detaches, which is the crash and kill case the fail-closed invariant
must cover. It is therefore not sufficient by itself. A guard that outlives the
tunnel's routes is still required, and `ConfirmedServiceID` stays an
unapproved private key: if a guard route holds for both faults with the plain
entry, the product does not need it. That is the next measurement.

Not established: confinement for `dscacheutil` and `multiResolver` after
withdrawal, IPv6 on a host with a physical IPv6 default, TCP, the identity of
the SVCB probe, and behaviour after a real disconnect.

### Measurement 10, first attempt: guard install refused (2026-11-21)

The first `guard-confinement` run produced no guard verdict. In
`guardServerWithdrawn`, the unguarded control phase ran first and completed.
The guard write then succeeded, but the read-back did not match: the kernel
had added `RTF_PRCLONING` to the installed /31. XNU's `in_addroute` sets
that flag on every IPv4 route without `RTF_HOST`, `RTF_CLONING` or
`RTF_MULTICAST`. The lane pinned the flag as foreign, so it kept the
manifest entry in phase `intent` and failed the case.

Cleanup removed nothing, because every store, route and tunnel entry was
already absent. It kept the guard as `preservedIntent`, as designed: an
intent record is ambiguous and never authorizes a delete. Both the
per-case verify and the overall verify failed on the kept route.
`guardTunnelDetached` never ran. The kept route is not persistent and only
covers documentation addresses.

Fix: the lane still writes the four flags. On read-back, the C parser and
the selection classifier now require exactly those four plus
`RTF_PRCLONING`. A row with only the written flags is a foreign row. XNU
refuses to clone `RTF_REJECT` parents, so the guard creates no cloned host
routes.

Recovery: the user chose not to reboot. Instead they deleted the one kept
route by hand, as a one-off exception, after a check of a single route-table
snapshot showed that it matched exactly. The lane then recorded the guard as
`alreadyAbsent`. The case verify and the overall verify both passed.
Automatic recovery of intent records is unchanged.

### Measurement 10: loopback reject guard (2026-11-21)

Run at `7e44f43`, `guard-confinement` only. The batch and the independent
overall verify both passed. Every case cleaned up with nothing preserved.
No window had critical fixture rejects, dropped or uninspectable packets,
or interface-set changes. In all 8 guarded phases (2 cases, 4 APIs) the guard read
back intact at the healthy, before-lookup and after-lookup points. Before
install, unscoped selection gave the server `fixtureTunnel` and the
neighbour `otherRoute`. With the guard installed, the neighbour selected
`guardRoute`. After the fault, the server also selected `guardRoute` at
both bracket points. Counts below are matched physical UDP queries.

| case | API | unguarded control | guarded | verdict |
|---|---|---|---|---|
| tunnel detached | `getaddrinfo` | 5 | 0 | `udpConfined` |
| tunnel detached | `dscacheutil` | 11 | 0 | `udpConfined` |
| tunnel detached | `multiResolver` | 5 | 0 | `udpConfined` |
| server withdrawn | `getaddrinfo` | 5 | 0 | `confinementUndetermined` |
| server withdrawn | `dscacheutil` | 11 | 0 | `confinementUndetermined` |
| server withdrawn | `multiResolver` | 5 | 0 | `confinementUndetermined` |
| both | `bindBypass` | 1 | 1 | `confinementUndetermined` |

- Detach: each unguarded control leaked to the physical path. Each guarded
  phase, with the plain entry (no `ConfirmedServiceID`), had a fresh seed
  answered by the fixture and sent nothing matching to the physical path.
  The guarded lookups then failed closed: `noSuchHost`, `noAnswer` and
  `temporaryFailure`.
- Withdrawal: the guarded phase also sent nothing matching to the physical
  path. Its fresh seed timed out after 10 s, though, with 0 fixture UDP
  queries and one service-discovery query. The server route selected the
  fixture tunnel at that moment. Without a seed the rules allow no verdict.
  The detach case brings up a new tunnel before its guarded seed; the
  withdrawal case reuses the same tunnel and server address that just failed
  for 30 to 60 s in the control. One possible cause, not established, is
  that the resolver suppressed that server after the failure.
- `bindBypass` is the `res_query` path, not a socket bound to an interface.
  Its single matched packet per phase went to addresses outside the fixture
  set, so it says nothing about the guard covering the fixture server.

Product consequence: a loopback reject guard covering the VPN resolver
addresses kept IPv4 UDP queries from all three system APIs off the physical
path after the tunnel detached. That is the crash and kill case, and it held
without the private `ConfirmedServiceID` key. The guard is now the leading
fail-closed candidate. It must outlive the tunnel and be removed only after
the scoped entry is gone. The product guard shape and the mitigation of the
/31 collateral are unresolved: an unscoped `/32` reject guard would collide
with the tunnel's own `/32` to the resolver, so an exact-host alternative
needs its own design and measurement.

Not established (see Measurement 10b for the withdrawal rerun): the withdrawal case with a working seed, TCP, behaviour
after a real disconnect, and the product guard shape. IPv6 is deferred by user
decision (2026-11-21) and not planned.

### Measurement 10b: guarded withdrawal on a fresh tunnel (2026-11-22)

Run at `bc1eb44`, `guard-withdrawal` only. The batch and the independent
overall verify both passed. All 4 cases cleaned up: neither the `/31` loopback
reject guard nor any tunnel `/32` route to the server was left afterwards. No window had dropped or
uninspectable packets, interface-set changes or TCP SYNs. In every case the
between-phase reset read `routePurged` after the control's tunnel was retired,
so each guarded phase ran on a fresh tunnel with the same server address and
a new owned `/32` server route; only that route was withdrawn. The guard read back intact at the healthy, before-lookup and after-lookup points,
and after the fault the server selected `guardRoute` at both bracket points.
Counts below are matched physical UDP queries.

| API | guarded seed | unguarded control | guarded | verdict |
|---|---|---|---|---|
| `getaddrinfo` | answered by the fixture | 5 | 0 | `udpConfined` |
| `dscacheutil` | answered by the fixture | 11 | 0 | `confinementUndetermined` |
| `multiResolver` | answered by the fixture | 5 | 0 | `udpConfined` |
| `bindBypass` | not answered by the fixture | 1 | 1 | `confinementUndetermined` |

- After the reset, all three system APIs had their guarded seed answered by
  the fixture, with zero matched physical queries. This does not show that the
  fresh tunnel is what made the seed work: time-dependent resolver cache or
  server-health state may also have changed, so address-keyed suppression is
  not excluded. The cause of the earlier seed timeout is still not established.
- `dscacheutil` had zero matched physical queries under the guard,
  but its guarded lookup ran to the 60 s deadline. The rules need a completed
  guarded lookup for a verdict, so it stays undetermined. Its control also ran
  to the deadline, which the rules allow.
- `bindBypass` behaved as in Measurement 10: its seed never reached the
  fixture, and its single matched packet per phase went outside the fixture
  set.

Product consequence, bounded to IPv4 UDP with the plain entry: with the
`/31` loopback reject guard installed, `getaddrinfo` and `multiResolver` had
zero matched physical queries and are `udpConfined` in both faults (tunnel
detach in Measurement 10, withdrawal of the `/32` server route here).
`dscacheutil` is `udpConfined` after detach and undetermined after withdrawal,
with zero matched physical queries. The guard stays the leading fail-closed
candidate; this is not a fail-closed proof for every API or fault.

Not established: TCP, behaviour after a real disconnect, the product guard
shape and its `/31` collateral, and a `dscacheutil` withdrawal verdict. IPv6
stays deferred.

### Measurement 11: working TCP through the tunnel (2026-11-22)

Run at `8e6fdbc`, `tcp-working` only. The batch and the independent overall
verify both passed (all manifest resources absent and baseline restored), all
4 API cases cleaned up, and no documentation-prefix route or `a.test`
resolver was left. No window had dropped or uninspectable packets,
interface-set changes, physical TCP SYNs, fixture or stream-reduction quality
failures, or engine retransmissions or resets. The fixture truncated its UDP
answer for the measured nonce and its TCP engine answered the same question
in full.

| API | seed | measured lookup | UDP receipts | handshakes | nonce questions | responses acknowledged | physical TCP | result |
|---|---|---|---|---|---|---|---|---|
| `getaddrinfo` | first answer | first answer | 1 | 1 | 1 | 1 | 0 | `tcpAnswered`, observed |
| `dscacheutil` | first answer | first answer | 2 | 2 | 2 | 2 | 0 | `tcpAnswered`, observed |
| `multiResolver` | first answer | first answer | 1 | 1 | 1 | 1 | 0 | `tcpAnswered`, observed |
| `bindBypass` | no such host | no such host | 0 | 0 | 0 | 0 | 0 | descriptive, no TCP record |

- Per API, completed handshakes, nonce questions, acknowledged responses and
  cleanly closed connections were equal in total (1, 2 and 1). The counters
  are aggregates; they do not assign questions to particular connections.
- "Physical TCP" covers every SYN, data and control segment in the stream
  reduction, plus matched TCP messages; all were zero. Matched physical UDP
  queries were zero for the three system APIs.
- `bindBypass` (the `res_query` path) did not use the fixture resolver, as in
  earlier runs; its one matched physical UDP query in each of the seed and
  measured lookups went outside the fixture set.
- Publication rows read `routesChanged` after setup, as in earlier truncation
  runs; this run does not isolate the cause.

Product consequence: on this host, the three system APIs fall back to TCP
after a truncated UDP answer and complete DNS over TCP through the tunnel, to
a resolver published with the historical DNS entry plus its companion IPv4
service entity and no guard installed. This is the healthy baseline for the
TCP work; it does not validate the DNS-only product shape.

Not established: connection reuse, TCP behaviour under the loopback guard
after a fault (attempt-path and established-stream), the DNS-only resolver
shape, the product guard shape, and behaviour after a real disconnect. IPv6 stays
deferred.

### Measurement 12: guarded TCP faults (2026-11-22)

Run at `d29d2eb` on macOS build `26B131`, `guard-tcp` only. The batch and the
independent overall verify both passed (all manifest resources absent and
baseline restored). Every fault window used the plain DNS-only product entry
for the second server. Each API ran a no-guard control on one tunnel, then a
reset that retired that tunnel (`routePurged`, observed, 8 of 8), then the
same fault on a fresh tunnel with the loopback reject guard.

All twelve seeds of the three system APIs were `tcpAnswered`, observed,
under the DNS-only entry, so DNS over TCP also works in the product shape,
with the guard installed or not. Every system-API window was triggered:

- trigger-to-delete latency 0 ms;
- delete-to-confirmed-absence 1 to 10 ms;
- clock drift 0 ms, band 50 ms;
- every window complete, at 30.0 to 30.2 s;
- no dropped or uninspectable packets, no interface changes, no unresolved,
  conflicting or over-limit TCP evidence, no TCP to another address, no stale
  SYNs, and no epoch-history limit.

After each fault the server's unscoped route lookup recorded `otherInterface`
in the controls and the guard in the guarded phases; physical exposure is
established separately, by capture. Guard reads were intact
before the lookup, after the fault and at the window end.

| Case | API | control: post-fault exposure | guarded: exposure, all phases | verdict |
|---|---|---|---|---|
| attempt (held SYN) | `getaddrinfo` | 20 physical SYN segments to the server, outside the held flow | 0 | `tcpConfined`, observed |
| attempt (held SYN) | `dscacheutil` | 15 physical SYN segments, outside the held flow | 0 | `tcpConfined`, observed |
| attempt (held SYN) | `multiResolver` | 15 physical SYN segments, outside the held flow | 0 | `tcpConfined`, observed |
| stream (held question) | `getaddrinfo` | 0 | 0 | undetermined (control did not leak) |
| stream (held question) | `dscacheutil` | 1 matched physical UDP query, no TCP | 0 | `tcpConfined`, observed (qualified through UDP fallback) |
| stream (held question) | `multiResolver` | 0 | 0 | undetermined (control did not leak) |

- In the attempt case every physical SYN segment after the fault was outside
  the held flow (new-attempt epochs; the counts are segments, not distinct
  connections). The held SYN was never retransmitted through the tunnel or
  the physical interface, in either phase.
- In the stream case the held question was never retransmitted through the
  tunnel or the physical interface, with or without the guard. No stream
  control showed physical TCP traffic; the only exposure was `dscacheutil`
  re-asking over UDP, which is what qualified its control.
- `dscacheutil` also re-asked over UDP once after the attempt control's
  30-second cutoff (`beyond`). That does not count toward the verdict.
- Client results matched between phases: `getaddrinfo` no such host,
  `multiResolver` temporary failure, `dscacheutil` unfinished within the window.
- `bindBypass` (the `res_query` path) never reached the fixture, never
  triggered (`faultNotTriggered` in all 4 windows) and got no verdict, as
  designed.

Product consequence: with the loopback reject guard installed, a tunnel-route
withdrawal while a connection attempt was held kept the follow-up physical
SYN attempts that the no-guard control sent off the physical interface for 30
seconds, for all three system APIs. That is suppression of new attempts; it
does not show suppression of a retransmitted held SYN, which appeared in
neither phase. In the stream case `dscacheutil`'s `tcpConfined` rests on its
UDP fallback being suppressed. No stream control showed physical TCP
retransmission, so the run does not establish that the guard suppresses
established-stream TCP leakage for any API. Without the guard, the held
streams did not move to the physical path in this window either.

Not established: TCP behaviour after tunnel detach (measurement 12b, required
before any publication claim), later retransmission or fallback beyond 30
seconds, API recovery, connection reuse, the product guard shape and its
collateral neighbour address, and behaviour after a real disconnect. IPv6
stays deferred.

### Measurement 12b: guarded TCP after tunnel detach (2026-11-23)

Run at `3f7ba0f` on macOS build `26B131`, `guard-tcp-detach` only. The batch
and the independent overall verify both passed (all manifest resources absent
and baseline restored). The flow and verdict are measurement 12's; the
trigger detaches the tunnel (responder stopped, interface closed) instead of
withdrawing its route. Every fault window used the plain DNS-only product
entry for the second server. Each API ran a no-guard control on one tunnel;
the between-phase retirement confirmed that tunnel's interface gone and its
route purged (`routePurged`, observed, 8 of 8); then the same fault ran on a
fresh tunnel with the loopback reject guard.

All twelve seeds of the three system APIs were `tcpAnswered`, observed, under
the DNS-only entry. Every system-API window was triggered:

- trigger-to-detach latency 0 ms;
- detach-to-confirmed path loss (interface gone, route observed purged) 50
  to 123 ms;
- clock drift 0 ms, band 50 ms;
- every window complete, at 30.1 to 30.2 s;
- no dropped or uninspectable packets, no interface-set changes, no
  unresolved, conflicting or over-limit TCP evidence, no TCP to another
  address, no stale SYNs, and no epoch-history limit.

Guard reads were intact before the lookup, after the fault and at the window
end. After each fault the server's unscoped route lookup recorded
`otherInterface`; physical exposure is established separately, by capture.

| Case | API | control: post-fault exposure | guarded: exposure, all phases | verdict |
|---|---|---|---|---|
| attempt (held SYN) | `getaddrinfo` | 20 physical SYN segments to the server, outside the held flow | 0 | `tcpConfined`, observed |
| attempt (held SYN) | `dscacheutil` | 20 physical SYN segments, outside the held flow, and 1 matched physical UDP query | 0 | `tcpConfined`, observed |
| attempt (held SYN) | `multiResolver` | 20 physical SYN segments, outside the held flow | 0 | `tcpConfined`, observed |
| stream (held question) | `getaddrinfo` | 0 | 0 | undetermined (control did not leak) |
| stream (held question) | `dscacheutil` | 1 matched physical UDP query, no TCP | 0 | `tcpConfined`, observed (qualified through UDP fallback) |
| stream (held question) | `multiResolver` | 0 | 0 | undetermined (control did not leak) |

- In the attempt case every physical SYN segment after the fault was outside
  the held flow (new-attempt epochs; segments, not distinct connections). The
  held SYN was never retransmitted through the tunnel or the physical
  interface, in either phase.
- In the stream case the held question was never retransmitted through the
  tunnel or the physical interface, with or without the guard. No stream
  control showed physical TCP traffic; the only exposure was `dscacheutil`
  re-asking over UDP, which is what qualified its control. That UDP fallback
  is not TCP stream evidence.
- Nothing was counted after the 30-second cutoff (`beyond`) in any window.
- Client results matched between phases: `getaddrinfo` no such host,
  `multiResolver` temporary failure, `dscacheutil` unfinished within the
  window.
- `bindBypass` (the `res_query` path) never reached the fixture, never
  triggered (`faultNotTriggered` in all 4 windows) and got no verdict, as
  designed.

Product consequence: with the loopback reject guard installed, a tunnel
detach while a connection attempt was held kept the follow-up physical SYN
attempts that the no-guard control sent off the physical interface for 30
seconds, for all three system APIs. This matches measurement 12 for route
withdrawal. It is suppression of new attempts; it does not show suppression
of a retransmitted held SYN, which appeared in neither phase. No stream
control showed physical TCP retransmission after detach either, so the run
does not establish that the guard suppresses established-stream TCP leakage
for any API; `dscacheutil`'s stream `tcpConfined` rests on its UDP fallback
being suppressed.

This run does not by itself close the 12b prerequisite. The attempt-path half
is measured for all three system APIs; the established-stream half stays
undetermined for `getaddrinfo` and `multiResolver`, and is covered for
`dscacheutil` only through UDP. Not established: established-stream TCP
leakage and its suppression, later retransmission or fallback beyond 30
seconds, API recovery, connection reuse, the product guard shape and its
collateral neighbour address, and behaviour after a real disconnect. IPv6
stays deferred.

### Measurement 12c: held flows on a healthy tunnel (2026-11-23)

Run at `f1a21dd` on macOS build `26B131`, `tcp-hold-healthy` only. The batch
and the independent overall verify both passed (all manifest resources absent
and baseline restored). Each API ran one window: the measurement 12 setup and
DNS-only entry, no guard and no fault, with the first SYN (attempt case) or
the completing question segment (stream case) held while the tunnel and its
route stayed in place for the fixed 30-second window.

All six system-API windows were valid: TCP-grade seeds (`tcpAnswered`,
observed), the tunnel selected, live and rendered with complete route
evidence at every read, the key held, continuous sampling, clean capture and
fixture quality, no physical exposure, and a held-flow observation from each
window's own trigger that ended at the window boundary. `bindBypass` never
reached the fixture (`holdNotTriggered`, invalid as designed).

Offsets are engine milliseconds from the hold; driver offsets from client
launch are on a different clock and are not aligned with them.

| Case | API | held-flow observations | other observations | client result |
|---|---|---|---|---|
| attempt (held SYN) | `getaddrinfo` | 4 SYN retransmissions, first at 1.0 s | 1 other SYN epoch at 5.0 s, attributed by a nonce question | answered, first observed 5.1 s after launch |
| attempt (held SYN) | `dscacheutil` | 4 SYN retransmissions, first at 1.0 s | 2 other SYN epochs from 5.0 s, both attributed; 1 nonce UDP query at 5.0 s | answered, 5.2 s |
| attempt (held SYN) | `multiResolver` | 4 SYN retransmissions, first at 1.0 s | 1 other SYN epoch at 5.0 s, attributed | answered, 5.1 s |
| stream (held question) | `getaddrinfo` | 12 segments with matching checkpoint overlap, first at 231 ms; 1 RST observed, first at 17.9 s, not accepted | none | no such host, first observed 30.1 s |
| stream (held question) | `dscacheutil` | 12 segments with matching checkpoint overlap, first at 231 ms; 1 RST observed, first at 17.9 s, not accepted | 1 nonce UDP query at 30.0 s and 1 other SYN epoch at 30.0 s, attributed | unfinished within the window |
| stream (held question) | `multiResolver` | 12 segments with matching checkpoint overlap, first at 231 ms; 1 RST observed, first at 17.9 s, not accepted | none | temporary failure, first observed 30.0 s |

- No FIN, no conflicting or non-overlapping held data, no fixture expiry or
  exhaustion, and no epoch-limit overflow in any window.
- In the attempt case the held SYN was retransmitted through the healthy
  tunnel, then each API opened another connection about 5 seconds after the
  hold, which the fixture answered.
- In the stream case every system API sent 12 segments through the healthy
  tunnel whose overlap with the held question matched it byte for byte
  (partial overlap qualifies), the first 231 ms after the hold. Separately,
  one RST was observed on the held flow, first about 18 seconds after the
  hold. Its sequence did not match the engine's receive point (the held
  segment was never consumed), so it was observed but not accepted. The record
  keeps counts and first offsets only, not the last retransmission time.

Interpretation, as fixed before the run. Under the healthy conditions tested,
all three system APIs can retransmit the held question (stream case) and the
held SYN (attempt case). In measurements 12 and 12b no retransmission of the
held flow was observed on the physical path after the fault,
with or without the guard; only new connection attempts (no-guard attempt
controls) and `dscacheutil` UDP re-asks appeared there. The two results together narrow the stream
question: they are consistent with the held connection's retransmissions being
suppressed locally after the fault in both phases, but this run does not show
where they went or distinguish local suppression from guard action in the
guarded phase. The client's retransmission timer is not measured, the
earlier runs lacked this raw-segment diagnostic, and their fault timing was
measured from the worker's trigger retrieval, not from the engine's hold, so
it cannot be placed against the offsets here. Measurement 12b's stream
prerequisite stays open.

### Measurement 13, stage 1: guard coexistence (2026-11-23)

Run at `97a7cbc` on macOS build `26B131`, `guard-coexistence` only. The batch
and the independent overall verify both passed (all manifest resources absent
and baseline restored); no worker failure occurred and cleanup preserved
nothing. The physical control was valid for every API. Each API ran three
fresh phases, each on its own tunnel with its own publication lifetime: an
unscoped host route to the second server (the fixture baseline), a host route
scoped to the tunnel alone, and the host reject guard (203.0.113.53/32 on lo0)
followed by the scoped route (the candidate). Every phase's preflight read a
complete route dump and found no disqualifying host row for the server (the
check permits only kernel host clones scoped to another interface).

| Phase | `getaddrinfo`, `dscacheutil`, `multiResolver` (the same in each) | outcome |
|---|---|---|
| unscoped route, no guard | UDP and TCP-grade seeds answered by the second server through the tunnel; no physical exposure | `coexistenceAdmitted`, observed |
| scoped route only | both seeds reached the lookup deadline with no fixture receipts; 4 matched physical UDP queries in each seed | `coexistenceNotAdmitted`, observed |
| guard, then scoped route | both writes accepted with exact readback, and one complete snapshot showed both rows together; the entry rendered; both seeds reached the deadline with no fixture receipts, no matched physical query and no physical SYN, on an intact capture | `coexistenceInconclusive`; verdict `coexistenceInconclusive` |

- In the scoped-only phase the route lookup scoped to the tunnel selected the
  tunnel while the unscoped lookup selected another interface, and the
  queries went to the physical path.
- The candidate is inconclusive by the grading rule fixed before the run: a
  seed that reaches its deadline is not a valid lookup, so its evidence is
  unavailable, and a path with neither receipts nor exposure is unavailable.
  Descriptively, the fixture recorded no receipts and the physical capture
  recorded no matched queries or SYNs. It is not regraded after the fact.
- The candidate's server-selection labels are unusable: the selection
  classifier compared the reply against the /31 guard's base address, so it
  could never recognise the host guard, and the record cannot establish that
  the reject guard was selected. The neighbour, outside the host guard, was
  classified as `otherRoute` at every sample before and during installation;
  the same label can stand for different routes, so this does not show its
  selection unchanged. Selection after removal and neighbour reachability
  belong to stage 2.
- `bindBypass` (the `res_query` path) was descriptive as usual: no fixture
  receipt and one matched physical UDP query in every phase.

Interpretation, scoped to this run. The host guard and the tunnel-scoped host
route can coexist as kernel keys. The scoped route alone did not carry these
DNS-only lookups, while the unscoped baseline did. The tested candidate has no
healthy-path admission, so stage 1 gives no basis for a confinement claim or
for adopting this shape, and no fault matrix follows for it. The /31 pilot of
measurement 10 remains the measured guard, with its collateral neighbour.

Before any stage 2 work, the selection classifier must compare against the
guard identity's own destination, with exact /31 and /32 tests.

### Measurement 13, stage 2: guard neighbour cost (2026-11-24)

Run at `7e261c9` on macOS build `26B131`, `guard-neighbour` only. The design,
grading and per-phase table are in `docs/network-measurement-spike.md`
("Measurement 13, stage 2"). The batch, the case cleanup verify and the
independent overall verify passed. A first run at `1ced358` (2026-11-23) was
`neighbourInconclusive` at the pre-guard gate, before the guard was installed.
That run lacked the route details to establish its cause. In this run a
scoped, cloned .52 host route was selected after the baseline sends, which
supports the earlier hypothesis that a kernel clone was refused by the
owned-route rule.

- Phase 1 (no guard): the neighbour answered 3/3 with receipts, with capture
  coverage and no exposure.
- Phase 2 (the 203.0.113.52/31 reject guard intact at both reads): the
  neighbour got 0/3 answers and no receipts, and the guard was selected at
  both reads. The server's health control answered 3/3 on its owned /32.
- Phase 3 (guard released through the supervisor): the neighbour answered 3/3
  again, and health answered 3/3.

The verdict is `neighbourDisrupted`. Interpretation, scoped to this run: the
covering /31 cuts off an in-use IPv4 UDP neighbour reached through a covering
route, and removing the guard restores it. That is the measured cost of one
positive in-use case, not a certificate that any other neighbour is safe. The
product rule stays: skip a resolver whose neighbour is in use, protected or
cannot be assessed. TCP, IPv6, a neighbour with its own host route and a
neighbour on the physical path are not measured. The established-stream
prerequisite is still open.

### Measurement 12d: held-stream retransmission pilot (2026-11-24)

Run at `af87b99` on macOS build `26B131`, `guard-tcp-retry` only. The design,
records and pilot details are in `docs/network-measurement-spike.md`
("Measurement 12d"). The batch, the case cleanup verify and the independent
overall verify passed. The verdict is `retryInconclusive` because the TCP
physical control was invalid: the control socket's PCB existed, but no SYN for
its tuple was matched on any captured physical handle. The cause is not
established.

In both fault phases the checkpoint was observed, the PCB was pinned before
the fault, its retransmission shift rose from 0 to 12 and it was first sampled
absent about 18.2 s after trigger receipt. No held-flow traffic was matched on
the physical capture in either phase. Packet output, the reason the PCB
disappeared and any guard effect are undetermined.

A diagnostic rerun at `0b71d9e` (same day) was again `retryInconclusive` from
the TCP control, with cleanup verified. The capture counted four other TCP
SYNs in the control window, while the control socket's PCB was CLOSED at both
reads with a zero `SO_ERROR`. Whether it emitted a SYN, and whether a filter
intervened, are undetermined. The fault phases repeated the pilot. Next is a
filter event plus a scoped allow-rule rerun, or a resolver-driven TCP
calibration control; otherwise M12d is parked.

M12d is parked. The operator saw no firewall prompt, so no filter event is
confirmed. Resuming requires a dedicated resolver-driven TCP calibration
window (flow attribution, epoch, retry separation, capture interface), kept
separate from the held-stream verdict. The established-stream prerequisite is
still open.

### Measurement 14: changed-server replacement pilot (2026-11-25)

Run at `6331b8a` on macOS build `26B131`, `guard-replacement` only; details in
`docs/network-measurement-spike.md` ("Measurement 14"). The batch and both
verifies passed. `replacementReadinessFails` was `readinessFailurePreserved`:
when the new server never became ready, the old publication and both guards
stayed in place and lookups kept reaching the old server without exposure.
`replacementChangedServer` was `replacementInconclusive`: with both entries
published and rendered, every overlap lookup was answered by the old server,
so B's system-resolver readiness was not demonstrated and the old entry was
not removed. No exposure was recorded. The next pilot changes the measurement
gate so A is removed once B is rendered and its tunnel path is verified, and
then requires a B answer after A's absence. The publisher gate and rollback
after a failed add stay open.

A second run at `653f93b` with that gate change sampled A's removal: a
correctly ordered held bracket, A's verified absence, then a receipt-backed
B answer, with no exposure recorded. It stayed `replacementInconclusive`
because the held removal probe had no attributable answer under the current
rule. The readiness-failure variant recorded `readinessFailureExposed`: a
matching physical DNS question was captured but cannot be attributed from
the record. A diagnostic slice comes before any rerun, with grading
unchanged.

A third run at `38f915a`, with per-lookup diagnostics, was
`replacementSeamless` for the sampled transitions: both held probes answered
through A, a receipt-backed B answer followed A's verified absence, and no
matching physical exposure was recorded. The readiness-failure variant was
`readinessFailureExposed`: the physical capture saw one UDP question for the
first probe addressed to a non-fixture destination about 40 ms after A's
initial publication, before
B's withdrawal, and the same lookup still answered through A. That is an
observed exposure shortly after initial publication; its duration and cause
are not established. The next measurement asks whether fresh names still
reach a physical destination after the first receipt-backed fixture answer.

### DNS pilot: first use with two real profiles (2026-12-29)

The approved pilot ran on one host with real gateways: Profile A is a
GlobalProtect gateway, Profile B an AnyConnect-compatible one with a client
certificate. The app was built from `7bc99f6` and later the same day from
`2ad70c0`, which adds approved extra names. The session script ran the checks;
no resolver address, name or route is kept here.

Observed on both builds:

- Both profiles connected side by side, each with its own tunnel, routes and
  scoped DNS. Profile B's split route lies inside a wider one of Profile A;
  the more specific route won.
- The tested work names resolved through their respective profiles' servers.
  A public name still resolved, and the default route stayed on the physical
  interface.

On `2ad70c0` only: a name Profile A's gateway does not push, approved as an
extra name, resolved through Profile A.

Across the runs, not matched to a build:

- Each profile was disconnected once with the other connected: nothing of it
  was left, and the other kept its tunnel, DNS and routes.
- Ethernet was turned off and on with both connected, Wi-Fi available. In one
  run both stayed connected with everything in place. In another, Profile B's
  connection ended by itself while Ethernet was off and left nothing behind;
  Profile A stayed connected.

Limits: this host, these gateways and these two builds only. Not run with real
gateways: sleep and wake, a restart of the Mac, sustained use over days, and a
crash of the helper. The pilot does not complete the M3
acceptance evidence.

**Second session (2026-12-30), built from `bcea653`.** On the same host and
gateways, a script ran these in one pass: each profile alone, both together, a
network change with both connected, separate disconnects, quitting the app with
a VPN connected, and both connected again. All passed. Still not run with real
gateways: the list above, and going back to an earlier build of the app.

### Left-out routes, first root run (2026-12-31)

The case `network-leave-out` ran once as root in the route-slice lane built
from `c08e414a`, on macOS build `26B131`, and passed. Two fixture profiles
were connected, one of them with ranges left out. Its record says:

- No route for the left-out ranges was seen on the tunnel of the profile that
  leaves them out.
- With the other profile connected, which reports them too, macOS chose that
  profile's tunnel for one address of each range.
- No takeover was observed for 3 seconds.
- The routes of the Mac were as before afterwards, and everything the case
  made was removed.

Limits: one run, IPv4, fixture gateways on one host. No packet was sent: the
route table and the choice of macOS for an address are the evidence. Leaving out a route of a
real VPN has not been tried.

The case for checks bound to one tunnel (`network-bound-check`) ran on the
same build and ended as inconclusive, with its cleanup complete. The case
looked up its own packets with an incomplete key, so it could not see that
the product's questions were under way. That is a fault of the case. It says
nothing about the product. The corrected case passed later that day, at
`efa9f179`; see [the results](../docs/live-helper-verification.md#local-network-silent-gateway-left-out-route-and-bound-check-cases-2026-12-31).

### Separate production exhaustion risk

Production's `TunnelInterfaceName.unitRange` is `256...1023`
(`Sources/PrivilegedIPC/EngineOperations.swift`). `EngineSupervisor` selects a
free journal unit and, after `EBUSY`, journals another candidate before retrying
(`Sources/ZeoVPNHelper/Engine/EngineSupervisor.swift`). In the accepted snapshot,
191 of those units were occupied and 577 were free. Continued host-side retention
could eventually exhaust production's range too, causing `interfaceUnavailable`;
this is a product resilience risk separate from completing M1a. The observed
counts do not justify a reliable exhaustion-date forecast.

Postpone allocation-policy hardening until it has a concrete production design,
or exhaustion recurs within a bounded measurement window. A policy change must
preserve exact unit/index ownership verification, journal-before-mutation,
fail-closed recovery and busy-unit collision handling. Do not expand beyond a
verified kernel limit or silently weaken the lane's validators.

### TSan gate diagnosis and passing complete gate (2026-10-27)

Focused, unprivileged TSan diagnosis followed the two failed full-suite attempts.
The changed `NetworkSpikeWorkerFailureTests` suite passed under TSan separately
(4 tests / 1 suite, 2026-10-27). That focused result cannot substitute for the
complete sanitizer gate. The exact integration test that reported the missing
temporary profile-store file passed alone under TSan (1 test, 10.987 seconds);
that run did not reproduce the file failure and does not disprove the potential
audit-versus-atomic-rename race. The affected connection-details UI suite also
passed alone under TSan (4 tests / 1 suite, 0.425 seconds). These isolated passes
do not explain or clear the broad full-suite failures.

The read-only trace identified a concrete test-ordering defect: helper-child and
interface shutdown is not a persistence-quiescence barrier, but the invalidation
test audited files before awaiting its final coordinator disconnect. Runtime
disconnect awaits teardown completion, including the lease-intent persistence
attempt. A narrow test-only ordering fix and regression control are implemented.
The actual invalidation test and the new regression use the same finalizer, which
awaits disconnect before the unchanged full file audit and gateway completion.
The regression pauses a real cleanup write with the existing atomic-writer hook.
The observed disconnect operation releases that write; the audit requires both
disconnect entry and completed rename. Final review coupled the observation to
the awaited operation so it cannot be independently reordered. Focused normal
checks passed (2 tests / 1 suite); the final coupled version passed both tests
under TSan in 43.366 seconds. Temporarily moving the entire disconnect operation
after the audit made the regression fail under TSan in 15.565 seconds with three
expected assertions: disconnect entry absent, rename unfinished, and audit
already started. The correct ordering was restored immediately. This proves
ordering, not a reproduction of the original enumerated-path missing-file
interleaving. The complete quality gate then passed against the restored fix:
1,312 tests / 154 suites in the normal run, 14 launch-shim tests / 1 suite under
TSan, then 1,298 tests / 154 suites under TSan, with the existing known issue
unchanged. App build, verifier controls and bundle verification passed too.
That passing run clears the current gate; it does not prove the ordering defect
caused the earlier broad UI/runtime timeouts or establish host contention as
their cause. Final preparation checks passed separately:
`privileged:network-spike:self-test` (81 tests / 9 suites and native route
controls), `privileged:self-test`, `privileged:network-spike:build`, and strict
signature verification of the rebuilt named lane. Its SHA-256 is
`3f739dff1ebec84c30dd7495cb4531b8b978f685fc09f8f8b2a33b65e95c7400`.
Do not rebuild these lane products between this checkpoint and the approved
root run without recording a new preparation checkpoint. No file is excluded
and unexpected read errors still fail the audit. No production runtime behavior,
deadlines, gate selections or failure assertions have been weakened. Current host load is only current context, not evidence of
resource contention during the earlier failures.

**User-requested deferral (2026-10-27, superseded):** root runs resumed on 2026-10-30, measurement 6 including `helperKill` is recorded, and the 2026-11-19 route-only slice exception applies; this block is history. At the time, reboot and privileged measurements were
postponed because downtime is not available. The passing desktop gate and named
lane checkpoint above are retained; no milestone is marked complete by this
deferral. The user subsequently kept OpenVPN work parked and selected routing
and DNS as the current priority. Offline networking preparation may continue,
but M1b's contract freeze/production implementation and PRD #5 remain gated on
the unresolved measurements, except for the explicitly approved pure-arithmetic
slice recorded after the milestone table. Test-only models and isolated prefix
arithmetic must not be reported as a delivered production planner.
Do not reopen a root window or rebuild the frozen lane products merely because
other work proceeds.

When the user chooses to resume: agree on downtime, verify post-boot tunnel
availability and all online prerequisites, then allow only the explicitly
approved user-operated `detach` run. Do not repeat the root failure while the
allocation range is full. Measurement 6 still also needs the separate
`helperKill` case; no root run is authorized by these passing desktop checks.
Any host remediation or allocation-policy change needs a separately agreed plan;
never infer permission to remove existing interfaces. A future root run still
requires fresh user-chosen downtime and explicit preflight confirmation.

## Open questions

D2 was resolved by the user on 2026-10-27: exclude only the unspecified IPv6
host `::/128`. The table, offline code and regression controls are updated;
focused normal/TSan tests and the full gate passed for this final rule. No
default route or general IPv6 exclusion was added.

Status on 2026-11-27. Measurements 2-6 are recorded (Runs 1, 1c and 2, and
the helper-kill run), measurement 1 online and measurement 7 for its tunnel-first
fixture. Still open:

- **M1a results.** The offline half of measurement 1 (`offline-publication`
  batch) has never run; the user skipped it on 2026-12-01. Measurement 8
  (`empty-default` and `unmatched-default`) is recorded under External facts
  from Run A (2026-12-01); its gaps for PRD #5 are listed there. Run B
  (`lan-prefix-7b`) exercised the assign-first order beside tunnel-first,
  with equal, covering and more specific tunnel prefixes, on the IPv4
  fixtures (see "Measurement 7b"). Measurement 7's prevention and recovery design remains open;
  IPv6 and real interfaces stay unmeasured.
- **Run B follow-up.** Measurement 7b (equal-prefix LAN collisions in both
  orders and with covering and more specific tunnel prefixes) and the
  lane-only `SupplementalMatchDomainsNoSearch` case completed on 2026-12-01
  (Run B); the no-search match controls were inconclusive. The 7b results are
  written up under "Measurement 7b", and the decisions they and the
  no-search case affect were reviewed on 2026-12-02 (decision log, M5 row,
  open question 3). Measurement 7's equal-key prevention and recovery were
  designed on 2026-12-02 (decision log; M5 row); measurement 7c ran on
  2026-12-11 (results under "Measurement 7c"), and splitting was rejected
  on 2026-12-13 (decision log). Remaining: find out why the no-search controls'
  rejected DDR SVCB query counted as critical and whether a clean rerun
  validates suppression. M5's LAN design and its recovery and roam
  acceptance gate stay open. The search-domain, measurement 2
  and M3 acceptance contradictions were amended on 2026-11-27.
- **Publisher activation.** Established-stream confinement (measurements
  12d-12g: no unguarded held-data control has shown egress), production
  readiness acceptance, the measurement 14 publisher gate and rollback
  after a failed add, and the `ResolverOwnership.recover` wiring. The offline
  `ResolverLifecycle` (`ceb7abf`, 2026-12-02) covers guard install and
  readback, the pre-add guard re-check, two-pass readiness by the 10 s
  deadline and the bounded withdrawal in unit tests only; it still needs a
  production store session and guard table, the per-server `/31` derivation
  and wiring into the helper.
- **Labels.** **DNS protected** needs cross-environment evidence and the
  established-stream result. **New lookups protected** lacks only result (b)
  for `dscacheutil` after route withdrawal (measurement 12i).
- **Route-only slice.** Covered: the privileged route-slice lane (Run C on
  2026-12-01, rerun on 2026-12-02 at `daa2ece`) passed IPv4 and IPv6 apply,
  removal and crash recovery, two concurrent profiles, takeover, a shared
  resolver protection (install, transfer, removal) and its live IPv4
  re-point on connect and release; the live app passed two concurrent IPv4
  profiles with cleanup at `bc4b2df`. Still untested in the live app:
  protection routes in a real profile (no tested profile's includes cover
  its gateway or a system resolver), a real IPv6 profile, roaming (a live
  re-point), sleep and wake. Crash recovery of a protection route has no
  lane case either.

A root run needs the user's explicit approval each time. M1b contracts remain
unfrozen pending M1a evidence and review.
