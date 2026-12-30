# PRD #85: Notifications When Automatic Reconnect Gives Up or Succeeds

- **Issue:** [#85](https://github.com/vtmocanu/zeo-vpn-bar/issues/85)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40), listed in [#55](https://github.com/vtmocanu/zeo-vpn-bar/issues/55)
- **Priority:** Low
- **Status:** Implementation complete: one pull request (#91). Checks that need a delivered notification are open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** PRD #47 (automatic reconnect), PRD #49 (notifications and the Settings page) and PRD #84 (the shared parts of the planner).
- **Design mock:** `prds/mockups/40-ux-redesign/window-settings.html`, which shows "A VPN connects or reconnects", off. `Mock deviation`: the checkbox is "A VPN reconnects by itself", on, and there is none for a connection the user made.

## Problem

After a drop there is one notification, "disconnected", and then silence. The user does not learn that the tries have stopped and that the VPN stays down, or that it is back.

## Outcome

Acceptance examples:

1. A connection drops: "A VPN disconnected". Five tries fail in silence. After the last one, "A VPN stays disconnected" / "Automatic reconnect has stopped. Open Zeo VPN Bar for details." takes its place and alerts again.
2. The same when the tries stop for another reason: the hourly limit, a cause that is not retried, owed cleanup, or Connect not being available any more.
3. A drop that is not retried at all, or whose first try is refused, gives only "disconnected".
4. A try connects: the drop's notification goes away. After one minute "A VPN reconnected" / "Automatic reconnect restored the connection." appears. It goes away when that connection ends.
5. The restored connection drops after 40 seconds: no "reconnected". A new "disconnected" if automatic reconnect tries again, and "stays disconnected" if it stops there. After ten minutes of connection the count of PRD #47 starts again, so a later drop is a new one, as in example 3.
6. The Mac sleeps during that minute: only the time awake counts.
7. The engine is repairing the tunnel by itself when the minute ends: no "reconnected" for that connection, also not after the repair.
8. The user presses Cancel, Disconnect or Connect, turns the option of the profile off, edits it, or quits: no "stays disconnected".
9. A try asks the user something: from there it is an ordinary attempt, with the notifications of PRD #49, and no "reconnected".
10. With the profile's page in front and its status card in full view, neither is posted.

## Out of scope

- A notification for a connection that the user made.
- A drop that the engine repairs inside the tunnel. The app does not hear of it as a drop.
- A limit on the number of notifications. The limits of PRD #47 bound the tries.
- The reason or the number of tries in the text. The page has both.

## Modules and seams

- **`ReconnectSupervisor`** reports through one hook that it gave up: a stop that nobody asked for, after at least one try that the runtime admitted since the count last started. An end report or a check before a try can be the cause. A try that waits for the user, and a sequence that the user or the app ended, are not reported.
- **`NotificationPlanner`**
  - The hook comes before the end report reaches the planner. The planner keeps the identity of that attempt, so the report adds nothing and there is one notification.
  - "Stays disconnected" is of the kind "ended", so it has that kind's option, place and end.
  - A new kind, "reconnected", for a connection made by such a try. The planner names the connection, the app waits, and then asks the planner again, if the runtime still has that connection: a drop can be on its way to the app.
- **`AppModel`** waits one minute on the clock that stops during sleep. One wait for each restored connection; one that ended meanwhile is ignored by its identity.
- **Visibility.** The page's status card now also counts for a connection that is up. "Stays disconnected" counts as seen only when the card has drawn the reason why the tries stopped; the failure alone does not say it.
- **Settings:** "A VPN reconnects by itself", on by default. "Stays disconnected" belongs to "A VPN drops or fails to connect".

## Testing decisions

- `NotificationPlanner`: each acceptance example that it decides.
- `ReconnectSupervisor`: which stops are reported as giving up.
- Through the real model, runtime and store with a fake engine: a drop, a failed try and the stop; a restored connection that holds, and one that does not.
- A delivered notification goes on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).

## Milestones

### M1: Both notifications and the checkbox

Everything above in one pull request, with `docs/usage.md`.

## Decision Log

- **A drop that does not recover gives two alerts** (user, 2026-12-30). This changes PRD #49, which had one for the whole time.
- **"Reconnected" is on by default and comes after one minute** (user, 2026-12-30). A connection that drops at once is not worth the good news.
- **"Reconnected" does not depend on what happened to "disconnected".** It can come without one before it when the user had the drop on screen, when "A VPN drops or fails to connect" is off, or when macOS refused that one. Leaving it out then would keep from the user that the VPN is up again.
- **A connection with the user's help is not "by itself".** Someone who answered a question knows that a connection was being made.
