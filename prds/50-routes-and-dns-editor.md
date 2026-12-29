# PRD #50: Routes and DNS Presentation

- **Issue:** [#50](https://github.com/vtmocanu/zeo-vpn-bar/issues/50)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Low
- **Status:** Blocked. Not startable until PRD #4 (split routing and scoped DNS), PRD #42 (window cards) and PRD #43 (editor tabs) are merged. Reviewed against what #4 shipped before work starts.
- **Depends on:** PRD #4 (unfinished), PRD #42, PRD #43. Full tunnel belongs to PRD #5.
- **Design mock:** `prds/mockups/40-ux-redesign/editor-routing.html`, and the routes and names cards of `window.html` (static HTML; open in a browser, or start at `index.html`).

Mock contract:

- The mock is the presentation reference: layout, order, wording. Implement it, not only this text.
- Small deviations for consistency with the app are expected. A larger deviation only when necessary, listed in the PR body under `Mock deviations` with its reason. An absent list claims parity. The deviations this PRD already knows are listed under Out of scope.
- The PR carries side-by-side evidence; applied state on a live VPN goes on the live acceptance issue #52.
- This PRD's text wins where it specifies; the mock governs what the text leaves out.

## Problem

PRD #4 delivers split routes and scoped DNS, an "Applied" and "Skipped" list on the details page, and a network section in the profile editor for its policy. It delivers them in the current plain layout. After the redesign (PRD #42, PRD #43) those two places would be the only ones that do not match.

## Outcome

PRD #4's network details and policy editor, presented as in the mock: routes and names cards on the profile page, and a Routes and DNS tab in the editor. No behaviour, rule or limit of PRD #4 changes.

Acceptance examples:

1. A connected profile's page shows a routes card and a names card with the applied counts and the resolver that `engine.status.network` reports, and each skipped item with PRD #4's own reason text.
2. In the editor's Routes and DNS tab, the Routes group has "Include gateway-reported routes" (the policy's `routes.usePushed` true) and "Use listed routes only" (false). Listed includes and excludes apply in both. DNS has its own group with its own switch for gateway-reported domains. Changing the routes choice leaves excludes, extra domains, server override and search domains unchanged.
3. A listed network inside the local network shows PRD #4's rule in words: the route is skipped so that the local route is kept. The text makes no claim that local devices are reachable.
4. The tab states that edits apply the next time the profile connects.

## Out of scope

- Any change to the policy's grammar, limits, validation, planner rules, or what the helper installs. PRD #4 owns all of them.
- "Everything" (full tunnel): PRD #5. The tab shows it disabled and marked planned, as in the mock.
- Known `Mock deviations`:
  - Per-item "applied" marks. PRD #4 reports counts and up to 32 skipped items, so the cards show counts plus the skipped list.
  - The mock's two labels "what the gateway reports" and "only what I list" covering routes and DNS together: the policy has separate switches, so the tab uses the labels in example 2.
  - "May become unreachable" for a local-network overlap: PRD #4 skips such a route, so the text says that.
  - An error for a resolver outside the listed networks: PRD #4 adds a host route for a usable server, so no such error exists. Whatever PRD #4 reports for an unusable server is shown.
  - "Another profile claims this domain" before saving, unless PRD #4 exposes that conflict to the editor; otherwise it appears after connect as a skipped item.

## Modules and seams

To be confirmed against PRD #4 as merged.

- **`NetworkStateDisplay` (pure).** Input: `engine.status.network` as PRD #4 defines it (state, installed route count, resolver summary, skipped items with reasons) and the gateway-reported metadata. Output: the two cards. It adds no fact of its own: what the wire does not carry is not shown.
- **Routes and DNS tab.** A new layout over PRD #4's editor model for the network policy. The routes choice is a view over `routes.usePushed`; the include and exclude lists sit beside it; DNS fields (gateway-reported domains switch, extra domains, server override, search domains) form their own labelled group. Every field PRD #4 made editable keeps a control.
- **Note on the profile slot.** `VPNProfile.networkPolicyExtension` exists today but must be empty: the model and codec refuse a value until PRD #4 supplies the payload and its codec. This PRD adds no payload and no codec change.
- No new input is accepted; PRD #4's bounds and validation apply unchanged.

## Testing decisions

- `NetworkStateDisplay`: pending, applied, partial and failed; zero and several skipped items; no resolver. In `Tests/ZeoVPNBarUITests`.
- Editor: switching modes changes only `usePushed` and `include`; a round trip through the tab preserves every other policy field.
- PRD #4's own editor and details tests keep passing unchanged.

## Milestones

### M1: Routes and names cards on the profile page

Blocked by: none inside this PRD (the PRD is blocked by #4, #42 and #43).

- `NetworkStateDisplay` and the two cards, replacing PRD #4's plain lists.
- `docs/usage.md` updated.
- Acceptance: example 1; mock parity with the cards in `window.html`, minus the listed deviations.

### M2: The Routes and DNS tab

Blocked by: none (independent of M1).

- The tab with the two-mode control, the advanced group, and the apply-on-next-connect note.
- `docs/configuration.md` updated.
- Acceptance: examples 2 to 4; mock parity with `editor-routing.html`, minus the listed deviations.

## Decision Log

- **Presentation only.** An earlier draft of this PRD defined its own policy payload, limits and conflict checks; PRD #4 already owns all of that (its M1 freezes the grammar and its M4 ships the editor). Rejected: a second definition that could contradict it.
- **Show only what the helper reports.** "Reported" is not "installed", and per-item confirmation is not on the wire.
- **Written now, blocked on #4.** The mock exists; the PRD is reviewed again when #4 merges, and nothing is built before that.
