# PRD #48: User-Defined Checks

- **Issue:** [#48](https://github.com/vtmocanu/zeo-vpn-bar/issues/48)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Implementation complete: all three milestones are merged, in two pull requests (#73, #75). Checks that need the real app, its Local Network prompt above all, are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** Nothing unfinished. This PRD covers checks for this Mac. Checks that belong to a VPN profile are PRD #53, which waits for PRD #4.
- **Design mock:** `prds/mockups/40-ux-redesign/window-health.html`, and the check form of `editor-checks.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, marks, wording. Implement it, not only this text.
- Small deviations for consistency with the app are expected. A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence (screenshots of the app next to the mock).
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

When something stops working, the user cannot tell from the app whether this Mac can still resolve a name or reach a host. They find out when their own tools fail, and cannot separate a VPN problem from a problem elsewhere.

## Outcome

A Checks page where the user defines checks for this Mac: what to test, the target, and optionally the result they expect. Each check shows pass, failed, or (with no expectation) just what was observed. Checks only read, and the page says where each check sends its traffic.

Acceptance examples:

1. A check "open a connection to `example.org` port 443, expect connects, give up after 3 seconds" shows pass with the time taken. Against a port nothing listens on, it shows failed with "refused".
2. The same check with "expect refused" passes only when the connection is refused, and fails on a timeout with "timed out after 3 s". Try it now and a scheduled run give the same verdict for the same result.
3. A check "ask resolver `198.51.100.53` for `git.work.example.com`, expect an address in `198.51.100.0/24`" shows pass with the returned address. With the expectation removed it shows the observed address and no verdict.
4. Before saving, each check shows its egress: for a host name target, "The name is looked up with this Mac's normal resolver, then a connection is opened from this Mac's current network."
5. A scheduled check that runs every 15 minutes shows when it last ran; Run all now runs every check once.

## Out of scope

- **Checks that belong to a VPN profile**, the editor's Checks tab, running after a profile connects, and "skipped while the profile is down" (PRD #53). Until PRD #4 a tunnel carries no traffic, so a profile check would leave by the normal network and could send a private name outside the VPN.
- Any fix action. A check cannot prove ownership of what it would change.
- Claims a check cannot back: no "nothing is intercepting DNS", no statement about which path an application used.
- HTTP, ICMP or scripted checks.
- Known `Mock deviations`:
  - The profile groups and the summary across profiles on the Checks page (PRD #53).
  - "Notify me when this starts failing" (PRD #84) and the popover summary line (tracked in #55).
  - "Suggested from what this VPN reported" (it would turn gateway text into check targets; not scheduled), "failed 2 of the last 5 runs" (no run history is kept), the "Default route" check and the observed-facts panel (route checks are not scheduled).

## Modules and seams

- **`CheckDefinition` (new, pure, in `VPNCore`).** Type (`tcpConnect`, `resolverQuery`, `systemLookup`), target, optional expectation, timeout (1, 3 or 10 seconds), schedule (off, or every 1, 5, 15 or 60 minutes), scope (this Mac here; PRD #53 adds profile scope).
  - Expectations: `tcpConnect`: "connects" or "is refused". Lookups: "an address", or "an address within a prefix".
  - Semantics, fixed here: a `tcpConnect` to a name tries the returned addresses in order within one deadline; "connects" passes on the first that connects; "is refused" passes only when the candidate set is not empty and every candidate gave an explicit refusal. A run that hits the deadline, or leaves a candidate untried (at most 8 are tried), is "timed out" or "incomplete", never "refused". A lookup passes "an address" when the answer holds at least one address record, and "within a prefix" when at least one address is inside it; `NXDOMAIN`, `SERVFAIL`, an empty answer and a timeout fail.
  - Validation: host names at most 253 bytes and well formed, addresses and prefixes parsed, port 1 to 65535.
- **`CheckRunner` (new, in the app, unprivileged).** Runs a definition and returns an observation and, when there is an expectation, a verdict. The same code serves Try it now, the schedule and Run all now.
  - It holds no helper client and calls no process or shell: a seam test asserts this, following `CapabilitySentinelTests`.
  - Bounds, enforced in the runner: at most 16 checks; one run of a given check at a time; a second request joins the running one only when it is for the same definition revision, and a result is published only to the revision it ran, so an edit followed by Try it now never shows the old target's result; at most 4 in flight and at most 16 queued, extra single requests refused; Run all now does not use the queue limit, it walks the full list in order, feeding the runner as slots free up; one deadline per run covering name lookup and every address attempt; in-flight work is cancelled and its sockets closed at the deadline; a result arriving after cancellation is discarded.
  - `resolverQuery` uses a small DNS client in the app: one UDP query to the address the user typed, port 53. The response is untrusted: only a reply from that same address and port is accepted, at most 512 bytes read, it must be a response whose transaction ID and question match, a truncated reply is its own outcome ("truncated answer", not retried over TCP), at most 16 answer records parsed with a bounded name-compression walk, at most 4 addresses shown. Anything else is "malformed answer".
  - `systemLookup` uses the system's cancellable resolver interface, never a blocking lookup that cannot be cancelled, so the in-flight bound cannot leak threads.
  - `tcpConnect` sends no payload after the connection opens.
- **Egress text (pure).** Each definition maps to one sentence saying where its traffic goes, shown before saving and before Try it now. `systemLookup` and a `tcpConnect` to a name send the name to whichever resolver the Mac uses at that moment; the text says so.
- **Storage.** A checks file beside the profile file, with its own schema version, bounded to 64 KiB. Missing: no checks. Unreadable: no checks run, the file is kept, and the page offers to start over. The profile file's schema is not changed.
- **Display.** `CheckResultDisplay` (pure): result text is built by the app from a closed set of outcomes plus addresses and durations; no text from the network is shown.

## Testing decisions

- `CheckDefinition`: validation and expectation tables (every outcome class for each type, several addresses) in `Tests/VPNCoreTests`.
- `CheckRunner`: against local TCP listeners and a local DNS responder. The DNS responder is a new test fixture in the checks' own test target (the existing `Tests/LiveFixtureGatewayTests` holds VPN gateway fixtures only). Malformed, oversized and mismatched DNS answers; bounds (join, queue limit, deadline, cancel, discard) with an injected clock.
- The no-privilege seam test above.
- Storage: round trip, limits, unreadable file, in `Tests/ProfileStoreTests`.
- Honesty: `HonestyAndHygieneTests` asserts result and egress copy states only the observation.

## Milestones

### M1: Define a connection check and try it

Blocked by: none.

- `CheckDefinition`, `CheckRunner` with `tcpConnect`, the egress text, storage, and the Checks page (sidebar entry, list, add and edit form, Try it now, result rows). Checks run only on Try it now.
- `docs/usage.md` gains a Checks section.
- Acceptance: examples 1, 2 (Try it now) and 4; mock parity with the check form of `editor-checks.html` and the this-Mac group of `window-health.html`, minus the listed deviations.

### M2: Ask a resolver directly

Blocked by: M1.

- `resolverQuery` with its DNS client and bounds, and the lookup expectations.
- Acceptance: example 3; a malformed or oversized answer shows "malformed answer" and does not crash.

### M3: Scheduled runs, Run all now, and system lookup

Blocked by: M1.

- The per-check schedule, Run all now, last-run time, and the `systemLookup` type with its egress note.
- `docs/troubleshooting.md` updated.
- Acceptance: examples 2 (scheduled) and 5; a scheduled run never overlaps a manual run of the same check.

## Decision Log

- **Checks are observations with an optional expectation.** A pass states only that the observation met the expectation. Rejected: built-in health verdicts, which claimed more than could be proven.
- **This-Mac checks first, profile checks in PRD #53.** A profile check must travel through that profile's tunnel to be meaningful and private, which needs PRD #4.
- **Read-only, unprivileged, in the app.** The helper stays the only component that changes network state, and it gains nothing here.
- **A bounded DNS client of our own for `resolverQuery`.** System lookups cannot be aimed at a chosen resolver. Rejected: shelling out to a lookup tool.
- **Separate storage file.** Checks change often and are not connection settings.
- **Egress is stated per check.** A lookup can send a private name to a resolver the user did not intend.
- **Two PRs.** First everything behind the page, which nothing in the app can start; then the page, the schedule and Run all now. The part that faces the network is reviewed and gated on its own.
- **A module of its own, `LocalChecks`, for the runner.** It depends on the domain types only, so it cannot reach the helper or a credential. `CheckDefinition` stays in `VPNCore`, the file in `ProfileStore`, the wording in the app.
- **Ignored or malformed.** A datagram whose header cannot be read, or that is not a response to this question (transaction ID, response bit, one question with the same name, type and class), is ignored, and the run goes on to its deadline. One that does match and is then larger than 512 bytes or breaks any other rule is "malformed answer". Otherwise one stray or forged packet could turn a good check red. At most 64 datagrams are ignored; then the run ends as "no matching reply".
- **One query asks for one record type:** IPv4 addresses, or IPv6 when the expected prefix is IPv6. The egress text and the result name the type, so "no address" does not read as "no such name".
- **Only the end of the alias chain counts.** An address record under any other name in the answer is not a result, and aliases that do not form one chain make the answer malformed.
- **"Refused" for a name means every address returned during this check refused.** The system's lookup has no final signal, so both address families must have reported and the lookup stays open while addresses are tried. An address that was skipped or not tried, or a family that failed, makes the run "incomplete".
- **A result belongs to one saved version, and the runner knows which one that is.** Every save makes a new revision, also when it brings back older content. The runner is given the saved list; a request for any other revision changes nothing. So a check has at most one run waiting, and the list of 16 bounds the queue for single requests and Run all now alike. At most 16 requests may wait for one run.
- **Checks are run only on request by default.** Changed on 2026-12-30 by the user: a new check starts with every minute (PRD #100). A schedule is set per check; its first run comes one interval after the check is saved or the app starts, so opening the app contacts nothing.
- **The app states why it may need the local network.** `Info.plist` has the usage text Apple recommends, and the page says that macOS may ask. How a refusal looks in a run still needs a live check (#52).
- **Try it now in the form runs a draft.** The form offers it before a check is saved. The runner has one place for a draft: it runs under an ID of its own with the same limits and deadline, before what waits, and the next draft or a changed or closed form cancels it. Test runs are numbered, so a late end or a late start cannot touch a newer one.
- **The checks can be reached without a profile.** The setup page and the recovery pages have no sidebar, but checks can run there, so a bar at the bottom opens the page as a sheet.
- **Only the newest result of a check shows.** The runner numbers and dates the runs as they end, because results can reach the page in another order.
- **An edit or a delete applies only to the version the user saw.** If the file holds another one by then, nothing is written and the page says so.
- **The deadline applies to what was seen, not to when the work returns.** A success that arrives after it is "timed out". A lookup that is cut off passes only if an address it already had meets the expectation.
- **The whole answer must be valid.** All sections are read to their exact end, and a compression pointer must lead to a part of a name read before. An OPT record makes the answer malformed: the query never offers it, and it can carry an error code of its own.
- **A checks file that is too large or not a plain file is left alone.** Its version cannot be known, so the app does not offer to start over.
- **Typed and looked-up addresses follow one rule:** a single host; no multicast, reserved, unspecified or link-local IPv6 address, also not as IPv4 written as IPv6.
- **"Could not connect" says that its cause is open.** macOS may refuse the app access to the local network, which cannot be told apart from an unreachable host. It is never shown as "refused". Scheduled checks need a live look at that prompt first (#52).
