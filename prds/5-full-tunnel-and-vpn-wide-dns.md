# PRD #5: Internet Traffic Through One VPN, and VPN-Wide DNS

- **Issue:** [#5](https://github.com/vtmocanu/zeo-vpn-bar/issues/5)
- **Umbrella:** [#6](https://github.com/vtmocanu/zeo-vpn-bar/issues/6) (networking for connected profiles)
- **Priority:** Medium
- **Status:** Draft, compared with the code on 2027-01-01: see "What is there already". One choice for the whole app instead of a switch in each profile (2026-12-30). The user's four decisions are recorded. M0's text and M2a's offer are in the code since 2027-01-01, not yet proven on a Mac with a server, so neither box is ticked; nothing of this PRD changes a route. Tests for the measurement (M1) are written and have not run.
- **Depends on:** PRD #4. Its routing parts are in every build since 2027-01-01. Each milestone below names what it still waits for, so PRD #4 need not be finished first.
- **Related:** PRD #53 (checks bound to a tunnel), PRD #47 (automatic reconnect), and the OpenVPN engine, whose servers often offer to carry all traffic.

## Summary

One choice for the whole app, off until the user makes it: **Internet traffic goes through: normal connection, or one VPN.** It lists only VPNs whose server offered to carry all traffic. The other connected VPNs keep their own networks. Everything is owned, verified and removed as in PRD #4. Answering every name through one VPN stays a separate question with a milestone of its own.

## Problem

Many VPN servers offer to carry all traffic. Zeo skips that offer: it connects with the server's own networks and says "needs a full tunnel". A user who wants the offer, or whose network requires it, has to use another app.

## Outcome

What is promised: while the chosen VPN carries the internet traffic, new connections to a destination without a more specific route go through its tunnel. Exceptions: local networks, the networks of other connected VPNs, the servers of connected VPNs, the Mac's own DNS servers, routes that other programs set, and programs that pick a network interface themselves. The details view lists the routes that are exceptions.

Acceptance examples (documentation prefixes and `.test` domains):

1. **Choosing.** A and B are connected, and only A's server offered all traffic. The choice shows "Normal connection" and "A". The user picks A and confirms a text that says what its operator can see. Zeo tests the internet through A first, then moves the traffic. The popover shows "Internet: through A". B's networks still go through B.
2. **The test fails.** The internet does not answer through A. Nothing is moved, and Zeo says so. The user can move the traffic anyway.
3. **IPv6.** While the traffic goes through A, connections to the internet over IPv6 fail at once instead of leaving beside the VPN, so programs use IPv4. The local network, link-local and multicast keep working. A network on which the block would not hold, or would stop the VPN itself, is refused, with the reason.
4. **A drops, normal choice.** The traffic goes back to the normal connection, and a notification says so. When A is connected again and the test passes or is turned off, the traffic goes through A again.
5. **A drops, "No internet until it is back"** (M3). New connections to the internet fail until A is back and the test passes or is turned off, or until the user picks something else, disconnects A, or quits Zeo. Zeo can still reach A's server.
6. **Switching from A to C** is one operation that nothing else interrupts. While it runs, some addresses still go through A and others already through C. If M1 confirms the block, no IPv4 traffic goes over the normal connection meanwhile when the block is chosen; IPv6 stays blocked. A switch that fails leaves A in place, verified, or says that a clean-up is pending.
7. **The end.** After "Normal connection", a disconnect, a quit, or a crash of the app or the helper followed by a new start, a verified clean-up shows that no route of this feature is left. A route that cannot be matched to its record stays and is reported as clean-up pending.
8. **VPN-wide DNS (M4).** Names outside other VPNs' domains are answered by the chosen VPN's servers, and nothing is left after a disconnect.

## What is there already

Compared with `main` on 2027-01-01, by reading.

| This PRD needs | In `main` | Missing |
|---|---|---|
| Protection routes for VPN servers and the Mac's DNS servers | Yes, for every address that an installed route of a VPN covers, shared between VPNs, and set again after a change of the network. A VPN whose route takes such an address into its tunnel is ended | With the quarter routes every such address is covered, so each one needs its route. At most 16 per connection of a VPN are recorded: to be checked against a real Mac with several VPNs |
| Changing routes while VPNs are connected | Yes, when one VPN takes over the routes of another that ended | The operation that the app asks for, and the holder |
| Quarter routes | No. Every route wider than `/8` (IPv4) or `/16` (IPv6) is left out and reported as "needs a full tunnel", or, when the tunnel has no address of that family, as that | All of it. They do not come from the server's list, so that rule stays as it is |
| Reject routes | Only to add and delete one for a pair of IPv4 addresses (`/31`, unscoped, on the loopback interface), for DNS. The helper's route writer refuses every other one | For IPv6 from M2b on, for both halves of IPv4 with M3, with a record in the journal. An older helper refuses a journal that it does not know, so the way back to an older version needs a look |
| Excludes | Cut out of the VPN's own routes | Routes of their own on the physical path |
| Routes that the user leaves out | Yes, and a VPN is ended when one of its routes covers such a range | **New: together, the four quarter routes of a family overlap every such range of that family, so this check would end the chosen VPN**, also when a more specific route takes the traffic elsewhere. They must count as excludes here, and the check itself has to change (M2d) |
| The server's offer as a fact | Yes for each family since 2027-01-01 (M2a); the app's details name those with an offer to show. Nothing acts on it. OpenVPN's runner also keeps its wish for all traffic, which is set for half of the addresses too | For each family: explicit, by the protocol, none, unclear |
| A request through the tunnel before the traffic moves | Sockets bound to a tunnel, for a VPN's own checks, IPv4 only | A route for bound sockets only. Those checks are skipped when other programs reach the address another way. That is the usual case before the switch, so this test needs a rule of its own |
| Notifications, app-wide settings, automatic reconnect | Yes | The new texts and the choice |

## Out of scope

- A guaranteed kill switch. "No internet until it is back" stops the ordinary case; "What this choice cannot do" lists where it does not hold.
- All traffic through a VPN whose server did not offer it.
- Captive portals, a VPN for single apps, proxy settings, and sending local networks through the tunnel.
- More than one VPN for the internet traffic.
- Connections that were open before a change. They may stall, break or go on by their old way.

## Decisions fixed by this PRD

| Decision | Choice |
|---|---|
| Setting | One app-wide choice: a profile ID or none, and what happens when that VPN drops. Kept with the app's other settings, not in the profile and not in its network policy. `routingScope` in the policy stays reserved with `split` as its only value |
| Who can be chosen | Only a VPN whose server offered all traffic at its last connection. The app remembers that as yes or no, without addresses. The helper checks it again for the current connection and refuses otherwise |
| What counts as an offer | A fact of its own in the runner's report, for each family: explicit (a pushed `0.0.0.0/0` or `::/0`, or both halves), by protocol (the protocol defines that a missing list means everything), none, or unclear. Unclear, a list that was cut off, or an empty list without such a rule is no offer. AnyConnect and GlobalProtect are traced one by one in the pinned OpenConnect source and with fixtures (M1); one says nothing about the other. OpenVPN's `redirect-gateway` sets the same fact |
| Choosing a VPN that is off | Does not connect it. The choice waits and is shown as waiting; the traffic uses the normal connection |
| Wire | An operation of its own that names one lease and its current attempt, or none, and the behaviour on a drop. It works while VPNs are connected, so nothing has to reconnect. It needs a new protocol version; the app never sends it to an older helper and says that the helper must be updated |
| One holder | The helper keeps one holder and switches under its network lock. There it checks again the holder, the offer, the attempt and the identity of the tunnel's interface before it changes a route. The same request twice changes nothing; one for an earlier attempt is refused. A second holder replaces the first, because the choice is one setting. Only leases of the calling connection can be named |
| Routes | Four quarter routes (`0.0.0.0/2`, `64.0.0.0/2`, `128.0.0.0/2`, `192.0.0.0/2`) on the holder's interface. The default route is never replaced or deleted. Quarters, so that a reject route can lie below them (see "When the VPN drops"). **A candidate until M1 has measured it** |
| IPv6 | **Planned, open until the user has decided (Open questions).** Zeo sends no IPv6 traffic through the chosen VPN and blocks it instead, with two reject routes on the loopback interface: `2000::/3`, which is all global IPv6 traffic, and `64:ff9b::/32`, which holds both reserved translation prefixes. Link-local, multicast and unique local addresses are not touched, and the local network keeps its own more specific routes. Reject, not blackhole, so that programs fall back to IPv4 fast. The block is set before the quarter routes and taken back after them. The app says while it applies that IPv6 is off |
| A DNS server of the Mac with an IPv6 address | One in the local network is not reached by the block. One outside it is blocked, when at least one other DNS server of the Mac stays reachable; if none would, the switch is refused. Whether macOS then moves on to the other server at once is measured in M2b |
| A VPN server with an IPv6 address | If a connected VPN reaches its server over IPv6, the switch is refused. A VPN that connects later gets that address rejected at once; whether it then takes the IPv4 address has to be checked in M2b |
| What still goes past the block | Only a route that is **more specific than the reject route it would bypass**. An ordinary IPv6 default route (`::/0`) is wider than both, loses to them, and does not refuse the switch. A route for exactly one of the two ranges that is not Zeo's own refuses it. So does a more specific one that is wider than `/16`, because it carries general internet traffic. Narrower ones, such as the local network or a `/48` of another program's VPN, reach only their own addresses: they are exceptions that the details name, as for IPv4, unless one leads to a translator (next row). Routes on Zeo's own tunnels do not count. By reading; the rules need route tables from real networks. A program that picks a network interface itself is not covered, as in "What this choice cannot do" |
| Networks that translate IPv4 into IPv6 (NAT64) | There, ordinary IPv4-only sites get IPv6 addresses inside a translation prefix, and a narrow route to it carries general internet traffic around the VPN, whatever its next hop or interface. A route inside `64:ff9b::/32` always refuses the switch. For any other prefix one rule holds: if the Mac has a route that would win over the block, or one for unique local addresses (RFC 4193), the app asks the Mac's DNS servers for the IPv6 address of `ipv4only.arpa` (RFC 7050). A proper answer without addresses means no translation, which is the usual case. If an address in the answer would go past the block, the switch is refused. A timeout or an error means that Zeo cannot tell, and refused. The app's answer can only refuse. Without such a route nothing is asked. Also refused: a network without real IPv4, where macOS itself translates, because the block would stop the VPN too. Expected to be recognised by the Mac's own IPv4 address from the range of RFC 7335; to be looked up and tested |
| When the helper looks | Before the switch; again in the step that sets the routes, under its network lock, because the test before the switch takes time; and then every 5 seconds, reading twice where it must be sure. If a way around appears later, nothing is changed, because going back would take the IPv4 traffic out of the VPN too. The popover says that part of the traffic goes around A, or that Zeo cannot tell, and a notification comes. So for some seconds traffic can go around before the user knows, and longer while the routes cannot be read |
| Excludes | They keep PRD #4's meaning: the destination goes where it would go without this VPN. The parts that another VPN's routes cover go through that VPN, and only the rest gets owned routes on the physical path, with a next hop copied like PRD #4's protection routes. Each of these routes must be more specific than a quarter route, so a wider exclude is split. If that does not fit within the limits, the switch is refused and nothing changes. Checked again whenever another VPN connects or disconnects |
| Physical next hop | Read from the kernel for each destination before the quarter routes are set, and kept independent of them when the network changes |
| Servers and system resolvers | PRD #4's protection routes for every live VPN server and every system resolver outside the local network, while a VPN carries the internet traffic |
| Routes the user leaves out of the chosen VPN | They count as excludes (2027-01-01). Until M2d a VPN with excludes or left-out routes cannot be chosen, and the app says why; and while a VPN carries the internet traffic, leaving out one of its routes is refused, with the reason. Ranges that the user leaves out of **another** VPN then go through the chosen one when one of its quarter routes wins, and the app says so |
| What goes with the tunnel | Only routes on the tunnel's own interface, such as the quarter routes. Reject routes lie on the loopback interface and stay: if the helper dies, what they block stays blocked until the helper has started again and cleaned up. The ones for IPv6 come with M2b: after such an end IPv6 stays blocked until the helper has cleaned up. IPv4 can still go through the tunnel for as long as its runner holds the interface, and uses the normal connection after that; if the app is gone too, when Zeo is opened again or the Mac is restarted (2027-01-01) |
| When the switch is refused | Before anything is changed: when the chosen VPN has excludes or left-out routes (until M2d), when more protection routes are needed than can be recorded (16 per connection), when the server does not offer all traffic for IPv4, and in the cases named in the rows about IPv6: a way around the block, a network that translates, a connected VPN whose server is reached over IPv6, no DNS server left, or when the helper cannot tell (2027-01-01) |
| Journal | A new version for the records of the reject routes (M2b, M3) and of M2d's excludes, written only while such records remain. Whether the quarter routes need a record is decided with the helper's plan; tunnel routes have none today. The way back to an older version is open only after a proven clean-up and a successful write of the older format, and only to a helper that reads that format. A clean-up that failed keeps the new version, which older helpers refuse (2027-01-01) |
| VPN-wide DNS | Separate (M4). PRD #4's measurement 8, Run A (2026-12-01, under "External facts" in [PRD #4](4-split-routing-and-scoped-dns.md)) supports a candidate: a resolver entry with an empty match domain beside the tunnel's own address. In that one run, on one macOS build with a fixture server, four lookup methods got their answer for an unrelated name from the fixture, and the default routes stayed as they were. **Open:** what that record lists as not covered, among it IPv6 servers, a server that does not answer, network changes and sleep |

### When the VPN drops

A short interruption is not a drop. While the engine repairs its session, its interface and routes stay, and traffic waits. A drop is the end of the attempt.

- **Back to the normal connection (default).** The quarter routes go with the interface, and the helper takes back the block of IPv6. A notification says that the internet traffic no longer goes through the VPN.
- **No internet until it is back.** While this is chosen, the helper keeps reject routes for both halves of IPv4 below the quarter routes from the start. The idea, to be measured in M1: when the tunnel's interface goes, the system removes the quarter routes with it, and the reject routes below them apply at once, without any program acting. If the measurement does not show that, this choice is not offered in this form. IPv6 stays blocked by the routes of M2b. Without them this choice is not offered under this name, because IPv6 would go past it. The helper keeps the protection route of that VPN's server, so that it can connect again.

The block ends when the user disconnects that VPN, picks another choice or quits Zeo, as soon as the helper has verified that its routes are gone. It starts only after that VPN has carried the traffic since the app was opened.

### What this choice cannot do

The app says this where the user picks "No internet until it is back", in short words, and `docs/usage.md` says all of it.

| Case | What happens |
|---|---|
| The app crashes | When the helper notices it, it stops the app's VPNs and takes the block away: without the app nobody could lift it. After a verified clean-up traffic uses the normal connection; until then it stays blocked or goes through the tunnel |
| The helper crashes | The reject routes stay. The tunnel can stay as well while its runner still holds the interface, and then its routes still win. At its next start the helper ends that runner and removes the routes, and traffic uses the normal connection until the VPN is back |
| App and helper both end without a clean-up | The internet can stay blocked until Zeo is opened again or the Mac is restarted |
| The clean-up at the helper's start fails, or a route no longer matches its record | The route stays and is reported, and the internet can stay blocked. `docs/troubleshooting.md` says how to remove it |
| Something else clears the routing table | The block is gone. The helper sees it when it next looks at the routes, and says so |
| After a restart of the Mac, before Zeo has connected | Nothing is blocked |
| A program that picks a network interface itself, or a program with administrator rights that changes routes | Not covered |
| The local network, other VPNs' networks, and the Mac's DNS servers | Stay reachable by design. So names that are looked up can still be seen outside the VPN |

### The test before the traffic moves

- **What is asked, and of whom.** One small web page of Apple, chosen for this test: `http://captive.apple.com/hotspot-detect.html`. Zeo expects one fixed text as the answer (to be confirmed in M1). The request carries no identifier of the app, the user or the profile. Apple sees the internet address it comes from.
- **The user knows.** The text that is confirmed before the first switch names the address. In the settings the user can enter another address or turn the test off.
- **Two requests, one lookup.** One request before the traffic moves and one after. The page's name is looked up by the Mac's normal DNS, so that lookup can be seen on the normal network. The page comes without encryption: a network in between can read, block or imitate it. So the test finds a path that does not work; it does not prove that one is safe. The text says how often Zeo asks and whom.
- **First test, then move.** The first request goes through the tunnel by a socket bound to its interface, as PRD #53's checks do, while all other traffic keeps the way it has: the normal connection, the VPN that carries it now in a switch from A to C, or the block after a drop. Only after the right answer does the helper move the traffic. The second one is an ordinary request. The right page alone proves neither the way nor who answered, so Zeo also checks that the connection used the tunnel's own address and interface. If it did not, the helper goes back to the state before the switch.
- **When it fails:** "The internet does not answer through A. Your traffic stays on the normal connection." In a switch from A to C: "The test did not succeed through C. Your traffic still goes through A." After a drop with the block, it says that the internet stays blocked. With "Use A anyway", because a VPN may block only this page.
- **When it runs:** when the user switches, and once when the VPN comes back after a drop. Not on a schedule; PRD #48's checks are there for that. If it fails after a drop, the traffic stays on the normal connection, or stays blocked, as the user chose.
- **Needs a measurement (M1):** a bound socket needs a route on that interface. The candidate is a default route that only bound sockets use (`RTF_IFSCOPE`). The measurement needs both controls: the bound socket uses the tunnel, the same socket without the binding keeps its earlier way, and without the route everything is as before. If it does not work, the only test left is to move the traffic, test, and go back when it fails. Then Zeo asks before each such test, because it can interrupt the internet for some seconds.

### What the user reads

- Before the first switch to a VPN: "The operator of A can then see which sites this Mac connects to, and may block some. Names are still looked up the way they are now."
- In the popover, only what the helper has verified, not what was chosen. While it applies: "Internet: through A". While the choice waits: "Internet: normal connection (A is not connected)". While blocked (M3): "No internet: waiting for A", with the action "Use normal connection".
- Instead of "needs a full tunnel", from M0: "This VPN reported a route for all IPv4 addresses. Zeo did not use it.", and the same for IPv6. Beside the route itself: "wider than Zeo can route". It says what was left out, not what the server offers, and not where the traffic goes: other routes can still send parts of it through a VPN. From M2c: "The internet traffic (IPv4) can go through A", with a way to the choice.
- The word "protected" is never used for this feature, in the app or in the guides. It would promise more than routes can hold.

## Decided by the user

All four on 2026-12-30, as recommended:

1. **When the chosen VPN drops:** back to the normal connection, with a notification. "No internet until it is back" is the other choice, offered only if the measurement in M1 shows that it holds at the moment of the drop, and with its limits named.
2. **The test:** Zeo asks Apple's page. The text before the first switch names the address; the user can enter another one or turn the test off.
3. **When the VPN comes back:** the traffic goes through it again by itself, with a notification, once the test has passed (if it is on).
4. **Names:** they stay as they are at first, and the app says so. Sending them through the VPN as well (M4) is to follow soon after M2.

## Decision log

| Date | Decision | Rationale | Impact | Owner |
|---|---|---|---|---|
| 2026-10-07 | Optional and default off | Most profiles are split; full tunnel is a per-network requirement | No change for existing profiles | User |
| 2026-10-07 | Separate PRD, blocked by #4 | Independently valuable; must not delay replacing the external DNS setup | None | User |
| 2026-10-07 | Two independent switches | Some networks require all DNS but route only their subnets, and the reverse | Test all four combinations | Lead and buddy |
| 2026-10-07 | Half-default routes, never replace the default | Removing ours restores the previous state; no interaction with primary-service routing | Protection routes required | Lead |
| 2027-01-01 | Planned: IPv6 is blocked while a VPN carries the internet traffic, with `2000::/3` and `64:ff9b::/32` instead of two halves | Without the block the switch would have to be refused on every network with IPv6, as many home networks have. These two ranges leave link-local, multicast and unique local addresses alone | M2b gets bigger: the block must be cleaned up after a killed helper. Needs a measurement with IPv6 test addresses | Lead and helper's reviewer; the user decides |
| 2026-10-07 | Reject routes for a missing family | Otherwise that family bypasses the tunnel; reject gives fast fallback | IPv6-only destinations fail while connected | Lead, architect review |
| 2026-10-07 | Excludes as physical-path routes in full mode | Subtraction from `/1` exceeds the 512-route cap with realistic exclude lists | Re-pointed on roam like protection routes | Lead, architect review |
| 2026-10-07 | Protocol v4 for widened scopes | Fail closed with a clear refusal instead of `invalidArgument` from a v3 helper | Negotiation tests | Lead, architect review |
| 2026-10-07 | Reject routes and physical-path excludes journaled like protection routes | They outlive the tunnel interface | Startup and degraded-journal rules from PRD #4 apply | Lead and buddy |
| 2026-12-30 | One choice for the whole app instead of `routingScope` in each profile. Replaces "Two independent switches", the policy extension version 2 with its migrator, the reservation at `engine.start`, and the refusal `scopeHeldByOtherProfile` | Only one VPN can carry the internet traffic, so one setting says it without conflicts, and it can be changed while VPNs are connected | New operation instead of wider profile values; VPN-wide DNS decided on its own | User |
| 2026-12-30 | Only VPNs whose server offered all traffic | Without the offer the server usually drops such traffic | The offer becomes a fact in the runner's report | User |
| 2026-12-30 | Quarter routes instead of half routes, as a candidate | A reject route can lie below them and should apply by itself when the interface goes | Replaces "Half-default routes"; needs a measurement | Lead |
| 2026-12-30 | A block is offered, with its limits named | A choice the user asked for; more than this would be a promise that a crash could break | Kill switch stays out of scope | User and lead |
| 2026-12-30 | Test through the tunnel before the traffic moves | A path that lets nothing through is noticed before the traffic uses it | Two requests to a named address, changeable, can be turned off | User |
| 2026-12-30 | When the VPN is back after a drop, the traffic goes through it again by itself, with a notification | The user chose that VPN for the traffic; asking each time would leave it on the normal connection unnoticed | The test runs once before the traffic moves back | User |
| 2026-12-30 | Names stay as they are at first, and the app says so; M4 follows soon after M2 | The internet traffic is useful on its own, and M4 has open questions | M4 stays in this PRD | User |
| 2027-01-01 | M2 is split into four steps, and a step that needs no measurement comes first (M0) | Each step is small enough for one review, and can be used by itself, but for M2b: nobody gets a switch that moves the traffic untested | M2b needs only the first part of the measurement | Lead |
| 2027-01-01 | Left-out routes count as excludes for the chosen VPN | The helper ends a VPN that routes a left-out range into its tunnel, and the quarter routes of a family together overlap every range of it | Refused until M2d | Lead |
| 2026-10-07 | Guarantee scoped to the routing table | More specific routes override `/1` routes by design | Exceptions listed in details | Lead and buddy |

## Modules and seams

- **Runner report:** for each family, whether the server offered all traffic. Filled by the OpenConnect mapper for a pushed default route and for an empty list where the protocol means everything, and later by the OpenVPN runner.
- **App settings:** the chosen profile, the behaviour on a drop, the test address. Deleting the profile or restoring profiles from a backup sets the choice to "normal connection".
- **Planner:** quarter routes, reject routes and physical-path excludes for the holder; the holder in the ownership table. PRD #4's limits carry over, and every route kind counts toward them. The choice of the underlying route ignores quarter, reject and physical-path routes.
- **Applier and journal:** route kinds `quarterDefault` (on the tunnel interface, gone with it), `reject` and `physicalExclude`. The last two outlive the interface, so they are journaled like PRD #4's protection routes, removed at the helper's start only when every field matches, and otherwise left and reported.
- **Order.** On: protection routes and physical excludes, then the reject routes that apply, then the quarter routes. Off: quarter routes first, then the rest. From A to C: C's protection routes and excludes, the reject routes, then each quarter in place, then A's rest. A step that fails takes back what this change added, sets every quarter route that was already changed back to its earlier interface and next hop, and verifies both; if that cannot be proven, the state is "clean-up pending", as in PRD #4.
- **Monitor:** when the network changes, every physical-path route is set again from a fresh lookup that ignores the routes of this feature.
- **Wire and runtime:** the new operation, and `engine.status.network` names the holder and whether the internet is blocked.
- **App:** the choice, the text before the first switch, the test, the line in the popover, the notifications.

## Testing decisions

- Planner tables: one and two families, excludes (also one that another VPN covers in part, one wider than a quarter route, and one that does not fit within the limits), left-out routes, other VPNs beside the holder, a switch from A to C, each with and without the block.
- App tests: only VPNs with an offer are listed; the choice survives a restart of the app; a repeated and a late request; an offer that is unclear or cut off; a deleted profile; an older helper; every result of the test, with a stand-in for the web page.
- Root lane, to an endpoint of its own, never to the internet: `internet-through-one`, `internet-switch`, `internet-drop-normal`, `internet-drop-block`, `internet-helper-killed`. Each compares routes with the state before. In the block cases a new connection must fail within a second, and a capture on the physical interface must not show it.
- Lane, live and manual results are recorded apart from the gate.

## Milestones

| # | Milestone | Blocked by | Acceptance |
|---|---|---|---|
| M0 | [ ] **Say what was left out.** App only: the text instead of "needs a full tunnel" | none | A VPN that reports `0.0.0.0/0`, `::/0` or both halves of a family as left out shows the new sentence once, in its details. One half alone, or another wide route, gets a text of its own, such as "wider than Zeo can route". The report names at most 32 left-out routes, so the sentence can be missing; it is never shown without such a route. Nothing about the routes changes |
| M1 | [ ] **Measure.** See "The measurement". Also, without root: how AnyConnect, GlobalProtect and OpenVPN each say "everything" | none for the parts without root; a visit with the VPNs off for the rest | Results recorded with the macOS version; the decisions above changed where they are contradicted |
| M2a | [ ] **The offer as a fact.** For each family, from the runner through the helper to the app, for the current connection | M1's part without root | Explicit, by the protocol, none and unclear are told apart in tests for each kind of server. A cut-off list is unclear. GlobalProtect is always unclear at first. An offer that changes at a reconnect is reported again. The app's details name the offer, also for AnyConnect servers that send no list. For OpenVPN it replaces the runner's own warning about wide routes, which M0 does not touch |
| M2b | [ ] **Internet through one VPN, by hand.** The setting, the operation, the quarter routes, the block of IPv6, and back to the normal connection on a drop, with a notification. Refused in the cases of "When the switch is refused". Before an offer by the protocol moves traffic, the limit under "Open questions" (header names) is settled. After a drop the user chooses again. To change from A to C, the user goes back to the normal connection first. **Off in every build that is installed or released until M2c is done**, because nothing shows before the switch that the VPN can carry the traffic. Until then it proves the change of the routes and the way back, in tests and root cases | M2a, M1's batch `internet-routes` and the IPv6 case of `internet-block`, the user's decision on IPv6 (see Open questions), and PRD #4's correction for a retry with two protection routes at once | Each refusal is shown by a test, with nothing changed. The rules for IPv6 are tested with recorded route tables: a network with IPv6, one without, one with the routes of smart-home devices, one with a route to a reserved translation prefix and no IPv6 default route, and one each with a route to a network's own translation prefix through a next hop, on the local network, on another program's tunnel, and for unique local addresses. An ordinary `::/0` is allowed. A root case kills the helper during the block: after its next start the block is gone. A failed clean-up keeps the journal's new version; after a successful one, the helper of the version that is named as the way back reads the file. Acceptance examples 3 and 7. Example 1 without the test. Example 4 without the return |
| M2c | [ ] **The test, and the return.** The test before the traffic moves, and the traffic goes through the VPN again when it is back | M2b, M1's case `internet-scoped-default` | Acceptance examples 1, 2 and 4 |
| M2d | [ ] **Excludes, left-out routes, and the switch from A to C in one operation.** The check of left-out routes looks at the way that the traffic takes. Off as M2b until M2c is done | M2b | Acceptance example 6 without the block; the decision "Excludes" for a pushed exclude, a left-out route, and one that another VPN covers in part |
| M3 | [ ] **No internet until it is back.** Only if M1 shows that it holds | M2c, M2d, M1's batch `internet-block` | The case with the killed helper again, with IPv4 blocked too. Acceptance example 5, and example 6 with the block; every row of "What this choice cannot do" shown by a test or a recorded run |
| M4 | [ ] **All names through one VPN.** Soon after M2c. The Open questions decided first | M2c, PRD #4's M3 | Acceptance example 8; default route and primary interface unchanged; `scutil --dns` as before after a disconnect and a killed helper |

### The measurement

The root cases are written and were reviewed by reading. They are not in `main` yet, and nothing of them has been compiled or run. They use documentation addresses and the lane's own interfaces, so the Mac keeps its internet connection; the VPNs are off, as for every root case.

| Part | Needs | Answers | Time as root (estimate) |
|---|---|---|---|
| What servers say, with the local test servers; the order and the grades of the cases; how a reject route is written and read | nothing: part of the normal tests | M2a; whether a run of the cases can be judged | none |
| `internet-routes` | root, VPNs off | M2b: the quarter routes, the moment the interface goes, a killed writer, a network change, a change that stops half way. M3 only: quarter routes over reject routes | 2 minutes |
| `internet-block` | root, VPNs off | M2b: IPv6 blocked beside the quarter routes. M3: new connections in the block, the way back to the VPN, the VPN's server within the block, a network change. | 3 minutes |
| `internet-scoped-default`, last and alone | root, VPNs off. It is the one case beside the real default route, for bound sockets only | M2c: whether a bound socket reaches the tunnel while all other traffic keeps its way | 1 minute |

**What these cases cannot show:** they are one level below the real default route. Quarter routes for the whole address space would take this Mac's own traffic for some seconds. That is no part of M1. It is shown with M2b's own root case, which needs the user's separate yes. The same holds for the two IPv6 ranges planned here: the cases block two halves of a test range instead, which by reading works the same way. The real app and helper, sleep and a real change of the network come with M2b, too.

## Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| The reject routes do not apply in the way assumed | "No internet until it is back" has a gap | Measured in M1 before anything is built on it |
| The user expects more of the block than it does | Traffic outside the VPN that the user did not expect | The limits stand at the choice itself, not only in the documentation |
| A block is left behind | No internet, and the cause is not obvious | Journaled and removed at the helper's start; the popover says why; `docs/troubleshooting.md` has the way out |
| The network changes while a VPN carries the traffic | Traffic to the VPN's server goes into its own tunnel | Physical-path routes set again from a lookup that ignores this feature's routes |
| Another VPN signs in through the holder's tunnel | Its sign-in depends on the holder's network | Documented; its server is protected as soon as its engine starts |
| The Mac's DNS servers would go through the tunnel | Names no longer resolve | Protection routes for them |
| Services that exist only over IPv6 | They fail while the VPN carries the traffic | The app says that IPv6 is off; documented |

## Where to pick up

M0 and the parts of M1 and M2a that need no root can start at once. The root cases of M1 are brought up to date with `main`, compiled, and wait for a visit that happens anyway. The helper's route plan is not written before `internet-routes` has run, because the quarter routes are only a candidate until then. M2b also waits for the user's decision on IPv6 (Open questions).

## Open questions

1. **DNS holder while its tunnel is down** (gates M4). With VPN-wide DNS, a dead tunnel would make its resolver the only resolver until disconnect, reproducing PRD #4's failure mode 1. Options: withdraw the default-resolver entry while the engine is reconnecting and restore it when up (names briefly use the system resolver, which may conflict with a network's all-DNS policy), or keep it and accept the outage until the engine exits. To decide before M4.
2. **How VPN-wide DNS is chosen** (gates M4): by the same choice as the internet traffic, or by one of its own. Some networks need all names but only their own routes, so a choice of its own looks right; the user decides.
3. **IPv6** (gates M2b). Recommended, as planned above: IPv6 is blocked while the VPN carries the internet traffic. It makes M2b bigger, and it needs a measurement with IPv6 test addresses, within the run of M1 that is planned anyway. Otherwise the switch has to be refused on every network with IPv6, and "No internet until it is back" cannot be offered under that name. Asked when M2b is near. The user decides.
4. **Header names in other letters** (gates the offer "by the protocol" in M2b). OpenConnect 9.21 keeps only AnyConnect headers that begin with exactly `X-CSTP-`. It drops any other spelling without a log line and without an entry. A server that writes only its route header in other letters then looks like one without a list, which means everything. When all names are written so, there is no connection, because the library finds no MTU. No such server is known. In M2a this affects only a sentence. Before M2b, either the limit is accepted, or the library is patched, or only an explicit route counts as an offer.
