# PRD #50: Routes and DNS Presentation

- **Issue:** [#50](https://github.com/vtmocanu/zeo-vpn-bar/issues/50)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Low
- **Status:** M1 (the cards) in progress. M2 (the editor tab) is blocked until PRD #4's M4 (editable network policy) is merged. Reviewed on 2026-12-30 against what PRD #4 has on `main`.
- **Depends on:** PRD #4: its helper report is on `main` and is all that M1 needs; its M4 is open. PRD #42, PRD #43 and PRD #93 (the same addresses on the profile page). Full tunnel belongs to PRD #5.
- **Design mock:** `prds/mockups/40-ux-redesign/editor-routing.html`, and the routes and names cards of `window.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, wording. Implement it, not only this text.
- Small deviations for consistency with the app are expected. A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence; applied state on a live VPN goes on the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

PRD #4 puts split routes and scoped DNS into builds with the route flag. Normal builds leave them out. On the profile page its report is a plain list without a title, between two cards. What the gateway asked for is in another card further down, and what the user gets and what was left out are hard to compare. PRD #93 adds one more card about the same routes.

What PRD #4 does not have yet: the network policy, its limits and its editor section (its M4). The profile's `networkPolicyExtension` must still be empty.

## Outcome

PRD #4's report and policy editor, presented as in the mock: routes and names cards on the profile page (M1), and a Routes and DNS tab in the editor (M2). No behaviour, rule or limit of PRD #4 changes.

Acceptance examples:

1. A connected profile's page has a "Routes through this VPN" card with the number of applied routes, what the gateway asked for, what was left out with PRD #4's own reason, and the addresses it shares with another connected VPN. A "Names resolved by this VPN" card has the state of DNS, the resolvers in use, the names the gateway asked for, and what was left out. A build without the route flag shows the page as before.
2. In the editor's Routes and DNS tab, the Routes group has "Include gateway-reported routes" (the policy's `routes.usePushed` true) and "Use listed routes only" (false). Listed includes and excludes apply in both. DNS has its own group with its own switch for gateway-reported domains. Changing the routes choice leaves excludes, extra domains, server override and search domains unchanged.
3. A listed network inside the local network shows PRD #4's rule in words: the route is skipped so that the local route is kept. The text makes no claim that local devices are reachable.
4. The tab states that edits apply the next time the profile connects.

## Out of scope

- Any change to the policy's grammar, limits, validation, planner rules, or what the helper installs. PRD #4 owns all of them.
- "Everything" (full tunnel): PRD #5. The tab shows it disabled and marked planned, as in the mock.
- Known `Mock deviations`:
  - Per-item "applied" marks. PRD #4 reports counts and up to 32 skipped items, so the cards show counts, what the gateway asked for, and the skipped list.
  - The resolver beside each name: the report has one list of resolvers for all names, so the card shows it once.
  - The mock's two labels "what the gateway reports" and "only what I list" covering routes and DNS together: the policy has separate switches, so the tab uses the labels in example 2.
  - "May become unreachable" for a local-network overlap: PRD #4 skips such a route, so the text says that.
  - An error for a resolver outside the listed networks: PRD #4 adds a host route for a usable server, so no such error exists. Whatever PRD #4 reports for an unusable server is shown.
  - "Another profile claims this domain" before saving, unless PRD #4 exposes that conflict to the editor; otherwise it appears after connect as a skipped item.

## Modules and seams

**M1**

- **`RouteCardsDisplay` (pure).** Input: the helper's `EngineNetworkReport`, the metadata the gateway sent, and the overlaps of PRD #93. Output: the two cards. The reason texts stay those of `RouteReportDisplay`.
- **What the page can claim.** The report has the number of installed routes, not a list of them. The card therefore lists what the gateway asked for under that title, and never calls a single prefix applied. The number includes the helper's own routes to the VPN's DNS servers, so it can be higher than the list; the card says so when DNS is configured.
- **Names.** The report has the number of names in use, not a list. A name is therefore listed as asked for. Only the state `configured` shows resolvers as in use. The page never says that DNS is protected.
- **One place per fact.** While the cards show, "Reported by the VPN gateway" keeps the netmask, the prefix length and the gateway address only. Before the helper has reported, that card is complete and says that nothing is applied yet.
- **PRD #93's lines** move from their own card into the routes card, one part per other VPN. Their rules do not change.
- **After the connection ended**, both cards show the last attempt in the past tense, with the warning when the helper could not confirm the cleanup.
- **Layout.** Side by side when each gets 300 points, else one below the other.
- The answers of the `zeovpn` tool do not change.

**M2, to be confirmed against PRD #4's M4 as merged**

- **Routes and DNS tab.** A new layout over PRD #4's editor model for the network policy. The routes choice is a view over `routes.usePushed`; the include and exclude lists sit beside it; DNS fields (gateway-reported domains switch, extra domains, server override, search domains) form their own labelled group. Every field PRD #4 made editable keeps a control.
- **Note on the profile slot.** `VPNProfile.networkPolicyExtension` exists today but must be empty: the model and codec refuse a value until PRD #4 supplies the payload and its codec. This PRD adds no payload and no codec change.
- No new input is accepted; PRD #4's bounds and validation apply unchanged.

## Testing decisions

- Cards: every DNS state and hold reason, live and ended; no report yet; a failure; no and several left-out items, also more than the helper lists; no resolver; a count that is higher than the list; shared addresses with one and with two VPNs.
- A gateway's text goes through the existing sanitizer and caps.
- The build without the route flag shows the page as before.
- Pictures: both cards in both widths, light and dark, with short and with long lists.
- Editor: switching modes changes only `usePushed` and `include`; a round trip through the tab preserves every other policy field.
- PRD #4's own editor and details tests keep passing unchanged.

## Milestones

### M1: Routes and names cards on the profile page

Blocked by: none. PRD #4's report is on `main`.

- `RouteCardsDisplay` and the two cards, in place of PRD #4's plain list and PRD #93's own card.
- `docs/usage.md` updated.
- Acceptance: example 1; mock parity with the cards in `window.html`, minus the listed deviations.

### M2: The Routes and DNS tab

Blocked by: PRD #4 M4.

- The tab with the two-mode control, the advanced group, and the apply-on-next-connect note.
- `docs/configuration.md` updated.
- Acceptance: examples 2 to 4; mock parity with `editor-routing.html`, minus the listed deviations.

## Decision Log

- **Presentation only.** An earlier draft of this PRD defined its own policy payload, limits and conflict checks; PRD #4 already owns all of that (its M1 freezes the grammar and its M4 ships the editor). Rejected: a second definition that could contradict it.
- **Show only what the helper reports.** "Reported" is not "installed", and per-item confirmation is not on the wire.
- **M1 before PRD #4 is complete (2026-12-30).** Its report is on `main` behind the route flag, and the cards only show it. M2 waits for its M4, because there is no policy to edit yet.
- **No list of installed routes.** PRD #93 can work out which routes the helper should have, but the card must show what the helper says. A list would need a change of the helper's protocol, which this PRD does not make.
