# PRD #53: Profile Checks Through the Tunnel

- **Issue:** [#53](https://github.com/vtmocanu/zeo-vpn-bar/issues/53)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** In progress. Every build has the routes of #4 now, so no build skips the profile checks as such. A check still needs its VPN to be connected with a tunnel, which an unsigned build cannot do. The engine is merged. The interface (M1 and M2) is built. The root test that proves the binding, its condition for the merge, passed on 2026-12-31 ([results](../docs/live-helper-verification.md#local-network-silent-gateway-left-out-route-and-bound-check-cases-2026-12-31)); the live checks on #52 have not run yet.
- **Depends on:** PRD #4 (routes, in every build), PRD #48 and PRD #43 (both merged).
- **Design mock:** `prds/mockups/40-ux-redesign/editor-checks.html`, and the profile groups of `window-health.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, marks, wording. Implement it, not only this text.
- Small deviations for consistency with the app are expected. A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. PRD #48's listed deviations apply here too.
- The PR carries side-by-side evidence; results against a live VPN go on the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

"Connected" does not mean the VPN is useful: a name behind it may not resolve, or a host may not answer. PRD #48 lets the user check this Mac; it cannot say whether a given VPN works, because its checks use whatever path the Mac picks.

## Outcome

Checks that belong to a profile. They travel only through that profile's tunnel, run after it connects and on their schedule, and show as skipped whenever that path is not available.

Acceptance examples:

1. A profile check "ask resolver `198.51.100.53` for `git.work.example.com`, expect an address in `198.51.100.0/24`" runs after the profile connects and shows pass with the returned address. The query left through the profile's tunnel interface.
2. While the profile is down, connecting, or its interface is gone, the check shows skipped with the reason, and no packet is sent.
3. The profile disconnects while a check is in flight: the check is cancelled, its socket closed, and no result is recorded.
4. Deleting the profile removes its checks from the page. Restoring profiles from a backup clears all profile checks and schedules nothing.
5. A failing check never disconnects a VPN and never changes DNS, routes or interfaces.

## Out of scope

- `systemLookup` for a profile, and a profile `tcpConnect` to a bare host name: both would use the Mac's normal resolver and could send a private name outside the VPN. A profile connection check takes an address, or a name together with the resolver to ask through the tunnel.
- Everything PRD #48 lists as out of scope.

## Modules and seams

- **Profile scope on `CheckDefinition`.** A profile ID beside "this Mac". At most 16 checks per profile and 48 for all profiles together; this Mac keeps its own 16. The checks file is version 3 only while a profile check exists.
- **Path binding in `CheckRunner`.** For a profile check, every socket (the DNS query and the connection) is bound to the profile's tunnel interface, which an unprivileged process may do. If the interface named by the current attempt's connection details is absent, the check is skipped; it never falls back to another interface.
- **Eligibility, rechecked, fail closed.** A profile can stay `connected` while its details report that the engine is reconnecting. Before every socket operation (the lookup, and each connection) the runner requires a current, usable tunnel for the same attempt: connected, not reconnecting, not tearing down, the same interface as when the run began, and a bind that succeeded. Otherwise the check is skipped. Loss of eligibility cancels and closes in-flight work, and a result from a previous tunnel is discarded.
- **Scheduling.** Profile checks run once after the profile reaches connected and then on their schedule while it stays connected.
- **Cleanup.** No cleanup step kind is added. Checks whose profile no longer exists are dropped when the checks file is loaded and whenever a profile is deleted in this session.
- **Restore.** Pruning by absent ID is not enough: a restore can bring a deleted profile's ID back before any pruning. So restoring profiles from a backup clears all profile-scoped checks, with the same ordering as PRD #47's flag clearing: the clearing write is confirmed before the restored catalog is written or shown, and a failed clearing write refuses the restore. This-Mac checks are kept. A checks file that cannot be read, is blocked or is from a newer version also refuses the restore: it could become readable later and bring old checks back. A second copy of the app that writes checks during the restore is not covered.
- **Egress text.** "Sent only through this VPN's tunnel. Skipped when the VPN is not connected."

## Testing decisions

- Binding: with a fixture interface, the runner binds every socket for a profile check and skips when the interface is absent. Uses PRD #4's test stack and the fixture gateways.
- Eligibility: disconnect during lookup and during connect; attempt changes between the two; engine reconnecting; interface replaced; bind fails.
- Cleanup: orphans dropped at load and on delete; restore clears profile checks, including a restore that follows an interrupted deletion. In `Tests/ProfileStoreTests`.
- Live, on #52: with a packet capture on the physical interface, neither the DNS query nor the TCP connection of a profile check appears there, including during a reconnect and a teardown.
- The no-privilege seam test from PRD #48 still passes.

## Milestones

### M1: A profile check runs through its tunnel

Blocked by: none inside this PRD (the PRD is blocked by #4, #48 and #43).

- Profile scope, path binding, eligibility rechecks, run after connect and on schedule, skipped state, cleanup of orphans, the editor's Checks tab, and results on the profile page.
- `docs/usage.md` and `docs/troubleshooting.md` updated; the delete dialog mentions the profile's checks.
- Acceptance: examples 1 to 5; mock parity with `editor-checks.html`, minus the listed deviations.

### M2: Profile groups on the Checks page

Blocked by: M1.

- Groups per profile on the Checks page with the pass, failed and skipped summary.
- Acceptance: a page with one connected profile, one disconnected profile and this-Mac checks shows three groups with the right states; mock parity with `window-health.html`, minus the listed deviations.

## Decision Log

- **Bound to the tunnel interface, skip instead of fall back.** A profile check that silently used another path would report on the wrong network and could leak a private name.
- **Blocked by PRD #4.** Before it, the tunnel carries no traffic.
- **Orphans pruned at load, no new cleanup step.** Cleanup step kinds are a closed, versioned set; a lost checks entry costs nothing to drop.
- **No system lookup in profile scope.** It cannot be kept inside the tunnel. A connection to a name is a kind of its own that carries its resolver, and the sockets of a profile check come without a system lookup.
- **Every break of the tunnel ends a period.** Runs and results belong to one period, also when the engine repairs the tunnel under the same attempt, so a late result cannot bring a failure back.
- **Skipped is not a result.** It has no verdict and never counts as failing for the menu bar, the popover or a notification.
- **The run after connecting shows its result, but does not count towards the two failed runs of a notification.** Names and routes can need a moment. A check that runs only when asked does not run after connecting.
- **IPv4 only for now.** That a bound IPv6 socket stays in the tunnel is not measured, so an IPv6 address in a profile check is skipped.
- **Results say "reachable through" the profile.**
- **A check runs only while other programs would use the same tunnel.** The check asks macOS which interface ordinary traffic to the address would take: before anything is sent, and again after the answer. If that is not this VPN's tunnel, because a local network, another VPN or another program has the way, the check is skipped, and an answer that came meanwhile is dropped. The sockets stay bound to the tunnel. This holds for a given address, for the resolver, and for every IPv4 address found for a name: one with another way is enough. If a name also has an IPv4 address that no check may be sent to, such as this Mac's own, nothing is tried and the check is incomplete, which is a failure when it expects anything. The other VPN is named only when the interface is the usable tunnel of exactly one other profile. If macOS does not say which way it is, the check is skipped too. As with every skip, an earlier failure is forgotten and does not become a pass. This replaces an earlier rule, under which an address with another VPN's narrower route could still pass.
- **macOS answered this reliably in one measurement.** With two VPNs connected, it was asked about 9 addresses, 1,000 times each, and always agreed with `route -n get`. Not measured: while routes change. If it turns out to be unreliable there, the ranges have to come from the helper. A way that changes and changes back while one check runs is not noticed. A network filter of another program can take over a connection whatever the route is.
- **A check in a local network left out of the VPN is skipped (PRD #4).** Bound to the tunnel, it could pass through a wider route of the VPN while the Mac's other programs reach the local network. So an address that is given, asked or found there gets no socket, and the check has no verdict. One such address of a name is enough. A check that only asks a resolver has a result whatever address is in the answer, because it connects to none. The ranges are the ones the helper reports as held by a local network. A change of them begins a new period, so no earlier result stays.
- **A local network inside a wider route.** If the gateway sends only the wider route, the helper reports no left-out range, and it reports at most 32 skipped ranges. The question to macOS covers both. The reported ranges stay as they are, because a change of them ends a period and so removes earlier results at once.
- **Without the profile file, no checks are removed.** They go only when the profile file is there, holds what the app loaded or saved last, and the deletion is safely on the disk. Two limits are accepted for now: if somebody puts an older profile file in its place by hand, the checks of a VPN that is missing in it go at the next start; and if the file is missing and a new VPN is saved, there is a profile file again, and the next clean-up removes the old checks and certificate files.
- **The end of a period, not the interface number, refuses an old tunnel.** The root case brings back the same VPN after its tunnel is gone, not another VPN that gets its interface number; the end of the period, not the number, refuses the old one.
