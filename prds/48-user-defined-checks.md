# PRD #48: User-Defined Checks

- **Issue:** [#48](https://github.com/vtmocanu/zeo-vpn-bar/issues/48)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Not started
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
  - "Notify me when this starts failing" and the popover summary line (tracked in #55).
  - "Suggested from what this VPN reported" (it would turn gateway text into check targets; not scheduled), "failed 2 of the last 5 runs" (no run history is kept), the "Default route" check and the observed-facts panel (route checks are not scheduled).

## Modules and seams

- **`CheckDefinition` (new, pure, in `VPNCore`).** Type (`tcpConnect`, `resolverQuery`, `systemLookup`), target, optional expectation, timeout (1, 3 or 10 seconds), schedule (off, or every 5, 15 or 60 minutes), scope (this Mac here; PRD #53 adds profile scope).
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
