# PRD #95: Demo Mode for Screenshots

- **Issue:** [#95](https://github.com/vtmocanu/zeo-vpn-bar/issues/95)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Planned, no code yet
- **Depends on:** PRDs #42, #48 and #49, which are merged, and #92, #93 and #94, which change the popover, the icon and the profile page. Not startable until those three are merged.

## Problem

Every screenshot of the app shows the user's own VPN names, servers, usernames and addresses. Editing pictures by hand is slow and misses things.

## Outcome

A switch in Settings makes the whole app show a fixed set of invented VPNs and checks. The examples replace the real data. Nothing real is masked, so there is no list of places that masking could miss.

Acceptance examples:

1. Demo mode on: the menu bar icon and letters, the popover and every page of the main window show the examples only. No real name, server, username, address, certificate, check, log line or message is on any of them.
2. Two real VPNs are connected. They stay connected while demo mode is turned on, used and turned off.
3. Connect, Disconnect, edit, delete, forget a password, run a check, install or remove the helper in demo mode: the example changes and answers as the app would. The real store, Keychain, helper, login item and network see no call.
4. A real VPN drops while demo mode is on: automatic reconnect works as usual. Only the Demo group in Settings says "One of your own VPNs disconnected", without its name. After demo mode is turned off, the app shows the real state, and one notification comes for each VPN that still needs the user or dropped meanwhile and is still down. One that came back is not reported.
5. Quit in demo mode with real VPNs connected asks first, with their number and without their names.
6. The app is restarted: demo mode is off.

## Out of scope

- Masking real data, or a demo with the user's own names replaced.
- Choosing or saving the examples. Every start of demo mode begins with the same set.
- Hiding what other apps, macOS or the menu bar's other icons show in a screenshot.
- The command line tool: it always speaks about the real VPNs.

## What the user sees

- **Settings, group "Demo":** a switch "Show example VPNs", with the note "For screenshots. The app shows invented VPNs and checks instead of yours. Yours stay connected." While it is on, the group carries the label "Demo" and one more line: "Your own VPNs are not shown. Notifications about them wait until you turn this off."
- **Your own VPNs, in that group only:** "One of your own VPNs needs you" or "One of your own VPNs disconnected", with the number when there are more ("2 of your own VPNs need you"), never a name. The line goes when the reason does. Settings is the one page that is not meant for screenshots.
- **No other mark.** Nothing outside Settings says that demo mode is on, so that screenshots look like the app.
- **The examples.** Neutral names, `vpn.example.com` and other example hosts, documentation addresses. Together they show:

| Example | State |
|---|---|
| Work VPN | Connected, with interface and address |
| Client Portal | Waits for an answer to the server's question |
| Staging | Needs a password |
| Lab | Connected; its routes overlap with those of Work VPN |
| Office | Failed: the server's certificate is not the expected one |
| Data Centre | Not connected; Connect works and asks for nothing |
| Backup Site | Not connected; not shown in the popover while idle |
| Checks | One that passed, one that failed, one that has not run yet |

- Connect and Disconnect lead the examples through further states. The others (reconnecting, a locked Keychain, a password that was not saved, a cleanup that is owed) are not shown; see [Possible later step](#possible-later-step).
- **Any typed password or answer is accepted** and is not kept.
- **Choosing a certificate file** in the editor does not open the file dialog, which would show the user's own files. It takes an example certificate at once.

## Modules and seams

- **One place decides.** `ShownModel` (new, observable) holds the real `AppModel`, for the life of the app, and a second `AppModel` while demo mode is on. The app's scenes (menu bar label, popover, main window, Quit command) take `shown.model` and nothing else. No view, page or display type has a condition for demo mode; only the Demo group in Settings knows the switch. That group also gets two counts from the real model, how many VPNs need the user and how many dropped, and nothing else: numbers cannot carry a name.
- **View state is thrown away on a change.** Each scene's root view is identified by the model it shows, so no selection, draft, typed text or message crosses over in either direction. The switch sits on a page that no sheet can cover, so no editor with a draft can be open.
- **The demo graph.** `DemoComposition.make()` builds `AppDependencies` from parts that cannot reach anything real:
  - `ProfileStore` and `CheckStore` in a new private temporary folder, removed when demo mode ends and at quit. A folder that a crash left behind is removed at the next start.
  - A `CredentialStore` over a backend in memory that never calls the Keychain.
  - A scripted engine adapter, helper lease service, helper status and removal source, login item and check transport. None of them starts a process or opens a connection.
  - A notification delivery that shows nothing.
  - `terminate` goes to the real model's Quit.
- **The type system helps.** `DemoComposition` takes no argument from the real graph except the Quit hook, so the demo model holds no reference to a real store, helper client or runtime.
- **What always follows the real model:** the control endpoint of `zeovpn`, termination and its cleanup, the unlock hint, reconnect, certificate dates and scheduled checks. None of this changes when demo mode is turned on.
- **Notifications wait.** The real `NotificationDispatcher` gets a hold. While it is held, events still update the planner, but nothing is delivered, and notifications already shown are removed, because they can carry a real name. On release it posts one notification for each reason that is still true: a VPN that needs the user, or one that dropped meanwhile and is still down. The settings for these notifications and for the reconnect alerts (#85) decide as usual. A reason that ended meanwhile is dropped.
- **Quit.** The question comes from the real model, through the Quit hook, in a form without names: "Quit Zeo VPN Bar? This disconnects 2 of your own VPNs." Without a real connection Quit asks nothing; connected examples do not count.
- **Source rules.** The tests that forbid an `EngineAdapter` conformance and other test-like parts in the app get exceptions for the `Demo` folder only. A new rule forbids the names of the live parts (`SystemKeychainBackend`, `PrivilegedHelperClient`, `CheckRunner()`, `ProfileStorePaths.production`, `SystemLoginItem`, `SystemNotificationDelivery`) inside that folder.

## Testing decisions

- **No real value can appear.** A real model is filled with a different marker in every text it can show: profile name, hosts, group, username, pins, certificate name and issuer, slot labels, prompt texts and choices from the server, interface, addresses, routes, DNS names, diagnostics lines, checks and their results, pending deletions, messages. With demo mode on, the test mounts the menu bar label, the popover and every page through the same roots as the app, in every example state, and collects all text, accessibility labels, help texts and window titles, and a full dump of the shown model. No marker may be in them.
  - Control: with demo mode off the same collection finds every marker. A marker that is not found makes the test fail, so a new page or field cannot be missed silently.
  - A list of the text fields of the profile, check and certificate types is compared with the markers, so a new field without a marker fails too.
- **Nothing real is touched.** The real graph is built from recording parts. Every action of every page is performed in demo mode; the recordings stay unchanged, apart from the real model's own scheduled work, which is stopped in this test.
- **Real life goes on.** With demo mode on: a real attempt connects, drops, reconnects and waits for the user; `zeovpn status` reports it; none of it changes the shown model.
- **Notifications.** Held, withdrawn, released once per reason that is still true (needs the user; dropped and still down), none with the setting turned off, none for a VPN that came back, none for a reason that has ended, also when demo mode is turned on and off twice.
- **Switching.** On, off and on again gives the first examples again; no selection, draft or typed text survives; the temporary folder is gone.
- **The counts in Settings.** They follow the real VPNs, singular and plural, and the group shows no marker.
- **Quit.** With and without real connections, from the popover, the app's menu and a system request.
- **Pictures.** The render tests draw the examples, reusing their existing invented data where it fits.

## Milestone

### M1: Demo mode, safe and complete

- `ShownModel`, `DemoComposition`, the examples, the Settings group with its counts, the held notifications, Quit, all tests above.
- `docs/usage.md` gets a section "Demo mode", with what it does not hide: other apps, other menu bar icons, and `zeovpn` in a terminal.
- Acceptance: all six examples.

## Possible later step

A menu "State" in the Demo group that puts one example into any state, for pictures of the rare ones. Left out for now.

## Decision Log

- **Replace, do not mask (user, 2026-12-30).** Masking needs a rule for every place that shows something, and each new place can miss it. A second model has nothing real to miss.
- **A second model, not a condition.** The model already gets everything it touches through `AppDependencies`. Rejected: a flag in the views, or swapping the stores inside the running model, which holds live connections.
- **The switch is not stored.** A restart always shows the real VPNs, so nobody is left in demo mode by accident.
- **The label is in Settings only (user, 2026-12-30).** A mark elsewhere would be in the screenshots.
- **Trouble with a real VPN shows in Settings, as a number.** The user can look there; the popover, the icon and notifications stay clean. Rejected: showing it nowhere.
- **`zeovpn` stays real.** Scripts depend on it, and a demo answer could be taken for the truth.
- **Notifications wait instead of being dropped (user, 2026-12-30).** A VPN that needs the user must not be forgotten.
