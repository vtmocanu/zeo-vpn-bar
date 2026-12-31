# PRD #93: Warning When Two Connected VPNs Have Routes for the Same Addresses

- **Issue:** [#93](https://github.com/vtmocanu/zeo-vpn-bar/issues/93)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Implementation complete: one pull request (#98).
- **Depends on:** PRD #4 (routes and the helper's route report, "Profile overlap") and PRD #41 (the popup). Only in builds with routes switched on (`ZEOVPN_ROUTE_SLICE`).
- **Design mock:** none.

## Problem

Two connected VPNs can have routes for the same addresses. Then only one of them is used for those addresses:

- **The same route in both:** the VPN that connected first keeps it. The helper reports the skip, and the later profile's page lists it.
- **One route inside the other:** the smaller one is used for its addresses. This is allowed, and nothing reports it.

A service behind the other VPN can then be unreachable without a visible reason.

## Outcome

Acceptance examples:

1. Profile A is connected with `192.0.2.0/24`, then Profile B connects with the same route. The popup says: "Profile A and Profile B both have routes for some of the same addresses. Of your VPNs, Profile A is used for them."
2. Profile A has `198.51.100.0/24`, Profile B has `198.51.100.0/28`. The popup says the same, with "Of your VPNs, Profile B is used for them."
3. "Don't show again" removes the line. It stays away after a reconnect and a restart, whichever VPN connects first. When a gateway sends other routes and the shared addresses change, the line comes back.
4. Either VPN disconnects: the line and the section on the page go away.
5. A build without routes shows none of this.

## What the user sees

- **In the popup,** one block below the rows, with "Details" and "Don't show again". It is information in the normal text colour. The icon does not change, and there is no notification.
- **The last sentence** says what is the case at present, never what another setting would do. It speaks only about the VPNs, because a route of another program can still take single addresses. It has four forms: "Of your VPNs, Profile A is used for them.", "Of your VPNs, Profile B is used for them.", "Each is used for some of them." and, when the app cannot tell, "Open Details to see the addresses."
- **More than one pair:** "3 pairs of connected VPNs have routes for some of the same addresses.", with "Details" only. A pair that was turned off does not count.
- **Details** opens the page of the first VPN of the (first) pair. From there "Edit…" opens the profile editor, where a later part of PRD #4 will let the user leave out routes.
- **No button hands the addresses to the other VPN.** The app cannot promise that the other VPN then carries them.
- **On the page of both VPNs,** a section "Same addresses as Profile B" lists the shared ranges and which VPN is used for each: at most 8, then "and 5 more". It is there also after "Don't show again", because it is where the user looks when something does not work.
- There is no switch that brings back a line that was turned off.

## How the app knows

No change to the helper or to its messages. The app has, for each connected VPN, the routes the gateway sent (`EngineNetworkMetadata`) and the helper's report (`EngineNetworkReport`: the skipped prefixes with their reason, and the number of installed routes).

1. **Only VPNs whose routes are applied count:** connected (also while the tunnel recovers), with a report of the current attempt, and with no failure other than `takeoverFailed`.
2. **The routes of one VPN,** in the helper's order:
   1. Equal includes count once.
   2. An include that the report skips is dropped whole, before anything is subtracted. The helper decides on the original include when its family has no tunnel address, when it is too wide, or when it lies in a special-purpose range, and the skip then names that include.
   3. The special-purpose ranges, then the excludes, are subtracted as ranges. This leaves smaller routes behind, and the smaller route decides. The exclude `0.0.0.0/32` is ignored. The excludes are one list, given by the caller.
   4. A piece that the report skips is dropped too. This covers a local network, another tunnel's own address, the same route in another VPN and every other reason, which the app could not work out itself.
   5. Equal pieces count once.
3. **What a VPN asks for** is its routes from step 2 and the prefixes that were skipped because another profile has the same route (`ownedByOtherProfile`). A range is shared by two VPNs when both ask for it.
4. **Who is used** is worked out on addresses, not on pairs of routes. The shared ranges are cut into parts that do not overlap, and each part belongs to the smallest installed route of all connected VPNs that contains it. Example: Profile A has a `/16` and both `/25` halves of a `/24`, and Profile B has the `/24`. Profile A is used for all of it, although the `/24` is smaller than the `/16`. A part that a third VPN's route takes over names that VPN on the page.
5. **Check before a name is given,** for every connected VPN whose routes touch the shared range:
   - `skippedOverflow` is 0. Otherwise no name, without counting.
   - The number of its DNS server host routes is known exactly. It is 0 while DNS is held, not applied or not reported, and with `configured` it is the servers of the `dnsPlan` for which the VPN has no `/32` route of its own, plus one for each server of the `dnsPlan`: the helper also routes the neighbour address that shares the server's guard. One server inside a wider route gives 2. Only a fixture activation can declare the neighbour unused; the helper then adds no route for it, and the report does not say so. The app's number is then too high, never equal, and no VPN is named. In the failure and cleanup states it is not known: no name.
   - The number of routes from step 2 plus that number equals `installedRouteCount`, without any tolerance. All skips are known here, so the installed routes are among those of step 2, and equal numbers mean equal routes.
   - That the routes are still there is the helper's part: it reads them back while connected and not recovering, and ends the attempt when one is gone (`routesLost`).
   - If the check fails, the app does not say which VPN is used, neither in the popup nor on the page.
6. **Two readings in a row must agree** before the line appears or changes. The app reads each helper report twice a second but hears only of changes, so a reading counts when nothing changed it for 2 seconds. The line goes away at once when one of its VPNs disconnects. The names go at once when a named VPN disconnects or a connected one has no report yet; the addresses stay. The reports of two VPNs are not read at the same moment, so around a connect or a disconnect one of them can be older. Readings while a tunnel recovers do not change the line, because the helper does not read the routes back then.

**When a list was cut:**

- The gateway sent more routes than the app keeps (`overflow` contains `routePrefixes`): the helper then applies no routes for that VPN, so there is no overlap and no warning.
- The helper lists at most 32 skipped prefixes (`skippedOverflow` above 0): no VPN is named and the page adds "The list may be incomplete." What is still certain is shown: a range that a listed `ownedByOtherProfile` skip names. A nested range is not certain then, because a skip that was cut can be one of its routes. Without such a range there is no warning. "Don't show again" is not offered, because the shared addresses are not known in full.

**Limits.** The page says "Single addresses can differ." The app does not see:

- host routes of the helper for DNS servers, and those that keep each gateway and the system's DNS servers on the normal network;
- a route of another program or a local network inside the smaller route, or a local network that appears after connecting.

Shared DNS names are not part of this; PRD #4 reports them on the page.

**Coming with PRD #4:** the user can leave out routes per VPN, and the report then lists those ranges. They join the list of excludes in step 2. This PRD comes first and can be released alone, because no route can be left out yet. The change that lets the user leave out routes must add the subtraction in the same pull request, with a test. A left out half of a route can leave the number of routes unchanged, so the count does not catch every case, and that change must not be released without the subtraction.

## "Don't show again"

- Stored in the local preferences, for the pair, as a SHA-256 digest of all shared addresses, joined into the fewest ranges and sorted, before the page cuts its list to 8. A `/24` and its two halves then give the same digest. The file then holds no addresses from a gateway.
- The digest does not contain which VPN is used. With the same route in both, that changes with the order of connecting, and the line would come back almost every day.
- One digest per pair, the last one. It goes when either profile is deleted.
- When the preferences cannot be read, the line is shown. When it cannot be saved, the line stays and says so.

## Out of scope

- Changing which VPN is used, or an order of preference between profiles.
- A warning before connecting: the routes are known only afterwards.
- `zeovpn status`.

## Testing decisions

- A pure function from all connected VPNs' metadata and reports to shared ranges, in `VPNRuntime`, which knows both types. Cases: equal, nested both ways, both in one pair, the `/16` with two `/25` against a `/24`, a third VPN with a smaller route, an exclude that removes the shared range or leaves smaller routes, a skipped `0.0.0.0/0` with excludes, both families, every skip reason, a count that does not match in every DNS state, DNS configured with one and with two servers inside a wider route with a server that has its own `/32`, and with a neighbour declared unused, which must give no name (the expected numbers come from the helper's own report), cut lists, a failure.
- The same examples go through the helper's own route plan in `ZeoVPNHelperCoreTests`, which gets `VPNRuntime` as a dependency of the test target only. The app's side is given only what the wire report carries, with at most 32 skips. The routes of step 2 must equal the planned ones.
- One mixed reading does not show, change or store anything.
- Digest: a range and its two halves are the same, the order of routes and of VPNs does not matter, another range does. Store: round trip, pruned with either profile.
- Pictures of the block with the longest names, light and dark. A build without routes compiles without all of this.
- On a screen, for #52: two real gateways with a shared range.
