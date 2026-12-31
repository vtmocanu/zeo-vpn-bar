# PRD #50: Routes and DNS Presentation

- **Issue:** [#50](https://github.com/vtmocanu/zeo-vpn-bar/issues/50)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Low
- **Status:** M1 (the cards) is on `main`. M2 (the editor tab) is in progress: the Routes tab has the switches for reported routes and the user's own routes. With PRD #4's names and DNS servers of the user it has its first DNS sections and the name "Routes and DNS". The two switches for what the gateway reports come after that. The search domains, with their control in the tab, moved to [PRD #4's M4](4-split-routing-and-scoped-dns.md#milestones) (2026-12-31). Reviewed on 2026-12-30 against what PRD #4 has on `main`.
- **Depends on:** PRD #4: its helper report is on `main` and is all that M1 needs; its M4 is open. PRD #42, PRD #43 and PRD #93 (the same addresses on the profile page). Full tunnel belongs to PRD #5.
- **Design mock:** `prds/mockups/40-ux-redesign/editor-routing.html`, and the routes and names cards of `window.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, wording. Implement it, not only this text.
- Small deviations for consistency with the app are expected. A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence; applied state on a live VPN goes on the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

PRD #4 gives each VPN split routes and scoped DNS. On the profile page its report is a plain list without a title, between two cards. What the gateway asked for is in another card further down, and what the user gets and what was left out are hard to compare. PRD #93 adds one more card about the same routes.

PRD #4's network policy (its M4) comes in slices. On `main`, the user can leave out reported routes, with a Routes tab in the editor and a payload for `networkPolicyExtension`. The user's own routes come next, then the DNS settings. The switches for what the gateway reports come later.

## Outcome

PRD #4's report and policy editor, presented as in the mock: routes and names cards on the profile page (M1), and a Routes and DNS tab in the editor (M2). No behaviour, rule or limit of PRD #4 changes.

Acceptance examples:

1. A connected profile's page has a "Routes through this VPN" card with the number of applied routes, what the gateway asked for, what was left out with PRD #4's own reason, and the addresses it shares with another connected VPN. A "Names resolved by this VPN" card has the state of DNS, the resolvers in use, the names the gateway asked for, and what was left out. A build without the route flag shows the page as before.
2. In the editor's Routes and DNS tab, the Routes group has "Include gateway-reported routes" (the policy's `routes.usePushed` true) and "Use listed routes only" (false). Listed includes and excludes apply in both. DNS has its own group with its own switch for gateway-reported domains. Changing the routes choice leaves excludes, extra domains and server override unchanged. The same for search domains is a criterion of [PRD #4's M4](4-split-routing-and-scoped-dns.md#milestones).
3. The tab says PRD #4's rule for local networks in words. A route that is the same as an attached private network of ordinary size, or lies inside it, is skipped at connect. It is taken out when such a network appears later, unless the VPN's DNS needs it then. Its traffic may then go outside the VPN. Zeo tries to put the route back when the network is gone. The text makes no claim that local devices are reachable.
4. The tab states that edits apply the next time the profile connects.

## Out of scope

- Any change to the policy's grammar, limits, validation, planner rules, or what the helper installs. PRD #4 owns all of them.
- "Everything" (full tunnel): PRD #5. The tab shows it disabled and marked planned, as in the mock.
- Known `Mock deviations`:
  - Per-item "applied" marks. PRD #4 reports counts and up to 32 skipped items, so the cards show counts, what the gateway asked for, and the skipped list.
  - The resolver beside each name: the report has one list of resolvers for all names, so the card shows it once.
  - The mock's two labels "what the gateway reports" and "only what I list" covering routes and DNS together: the policy has separate switches, so the tab uses the labels in example 2.
  - "May become unreachable" for a local-network overlap: such a network can take a route from the VPN (example 3), so the tab says that, in one general sentence. A warning at the route itself is issue #141.
  - An error for a resolver outside the listed networks: PRD #4 adds a host route for a usable server, so no such error exists. Whatever PRD #4 reports for an unusable server is shown.
  - "Another profile claims this domain" before saving, unless PRD #4 exposes that conflict to the editor; otherwise it appears after connect as a skipped item.
  - An entry is typed into one field with Add below the list, and is not edited in its row: it is checked before it is in the list. To change one, remove it and add it again.
  - "Remove" as a word, where the mock has an x: the word says what the button does.
  - "Everything" stands at the end of the Routes group, not at the top, while it cannot be used. It moves to the top when PRD #5 makes it usable.

## Modules and seams

**M1**

- **`RouteCardsDisplay` (pure).** Input: the helper's `EngineNetworkReport`, the metadata the gateway sent, and the overlaps of PRD #93. Output: the two cards. The reason texts stay those of `RouteReportDisplay`.
- **What the page can claim.** The report has the number of installed routes, not a list of them. The card therefore lists what the gateway asked for under that title, and never calls a single prefix applied. The number can differ from the list in both directions: excludes and special ranges are cut out of a range and leave several routes, skips leave none, and the helper's own routes to the VPN's DNS servers count too. The card always says so.
- **Names.** The report has the number of names in use, not a list. A name is therefore listed as asked for. Only the state `configured` shows resolvers as in use. The page never says that DNS is protected.
- **One place per fact.** While the cards show, "Reported by the VPN gateway" keeps the netmask, the prefix length and the gateway address only. Before the helper has reported, that card is complete and says that the app waits for the report, because it cannot know yet what is applied. The notice that the gateway sent more than the app keeps goes where the lists go. It is not the helper's "more skipped" count.
- **PRD #93's lines** move from their own card into the routes card, one part per other VPN. Their rules do not change.
- **After the connection ended** only the helper's last report and the state of the cleanup are kept. The cards show that report in the past tense, without the gateway's lists and the shared addresses. The warning about an unconfirmed cleanup has its own card and shows also without a report; there are no counts and lists then.
- **Routes the user leaves out** (first part of PRD #4's M4) get a part of their own, "Left out by you", before "Left out by the helper". Whichever of the two changes lands second brings it, with a test:
  - It lists every entry of the report's `leftOutRoutes` once. With a failure in the report nothing is proven, so the title is "Requested exclusions".
  - A skipped range with the reason `excluded` that lies inside one of these entries is not listed again. Every other one keeps "excluded by the gateway".
  - "and N more skipped" does not say who excluded them.
  - A DNS server skipped as `excluded` inside such a range says "in a route you left out".
- **Layout.** Side by side when each gets 300 points, else one below the other.
- The answers of the `zeovpn` tool do not change.

**M2, to be confirmed against PRD #4's M4 as merged**

- **Routes and DNS tab.** A new layout over PRD #4's editor model for the network policy. The routes choice is a view over `routes.usePushed`; the include and exclude lists sit beside it; DNS fields (gateway-reported domains switch, extra domains, server override) form their own labelled group. [PRD #4's M4](4-split-routing-and-scoped-dns.md#milestones) adds the search domains there. Every field PRD #4 made editable keeps a control.
- **Note on the profile slot.** PRD #4 owns the payload of `VPNProfile.networkPolicyExtension` and its codec. This PRD changes neither. The tab builds on the Routes tab of PRD #4's M4, and its switches for single routes stay.
- No new input is accepted; PRD #4's bounds and validation apply unchanged.

## Testing decisions

- Cards: every DNS state and hold reason, live and ended; no report yet; an ended attempt without a report; a failure; no and several left-out items, also more than the helper lists; no resolver; a count that is higher than the list; shared addresses with one and with two VPNs.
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

Blocked by the switches for what the gateway reports, in PRD #4's M4. The search domains moved there with their criteria and block nothing here. Not blocked, and so built first: the switches for single reported routes (on `main`), the user's own routes, the user's own names and DNS servers, and the notes about when a change counts, local networks and full tunnel.

- The tab with the two-mode control, the advanced group, and the apply-on-next-connect note.
- `docs/configuration.md` updated.
- Acceptance: examples 2 to 4; mock parity with `editor-routing.html`, minus the listed deviations and the search domains.

## Decision Log

- **The search domains moved to PRD #4** (2026-12-31), beside the DNS measurement that decides how they can be written. Their control, its place in the tab and its criteria went with them. Nothing was dropped.
- **Presentation only.** An earlier draft of this PRD defined its own policy payload, limits and conflict checks; PRD #4 already owns all of that (its M1 freezes the grammar and its M4 ships the editor). Rejected: a second definition that could contradict it.
- **Show only what the helper reports.** "Reported" is not "installed", and per-item confirmation is not on the wire.
- **M1 before PRD #4 is complete (2026-12-30).** Its report is on `main` behind the route flag, and the cards only show it. M2 waited for its M4, because there was no policy to edit then.
- **M2 in parts (2026-12-31).** PRD #4's M4 comes in slices, so the tab does too. It stays "Routes" until it has a DNS setting. A control that has no effect yet is not shown, except full tunnel, which is marked planned.
- **No list of installed routes.** PRD #93 can work out which routes the helper should have, but the card must show what the helper says. A list would need a change of the helper's protocol, which this PRD does not make.
