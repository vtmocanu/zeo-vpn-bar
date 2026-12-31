# PRD #95: Demo Mode for Screenshots

- **Issue:** [#95](https://github.com/vtmocanu/zeo-vpn-bar/issues/95)
- **Umbrella:** [#40](https://github.com/vtmocanu/zeo-vpn-bar/issues/40)
- **Priority:** Medium
- **Status:** Implementation complete (#122, #129). How it looks in the installed app is open on [#52](https://github.com/vtmocanu/zeo-vpn-bar/issues/52).
- **Depends on:** PRDs #42, #48 and #49, and #92, #93 and #94, which change the popover, the icon and the profile page. All are merged.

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
| Lab | Connected; its routes overlap with those of Work VPN, until one of them is switched off in the example |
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
  - `ProfileStore` and `CheckStore` in a new private temporary folder, removed when demo mode ends. A folder that a quit or a crash left behind is removed at the next start.
  - A `CredentialStore` over a backend in memory that never calls the Keychain.
  - A scripted engine adapter, helper lease service, helper status and removal source, login item and check transport. None of them starts a process or opens a connection.
  - A notification delivery that shows nothing.
  - `terminate` goes to the real model's Quit.
- **Actions that leave the app are dependencies too.** Choosing a certificate file, saving the recovery report and opening System Settings go through one small `SystemActions` dependency instead of being called from the views. The demo version gives the example certificate and does nothing for the other two: the examples show neither the recovery page nor a button that opens System Settings. A source rule forbids file dialogs and `openURL` anywhere else in the app.
- **Taking the demo down, in this order.** The scenes show the real model again; the demo model accepts no more work; its attempts, checks, timers, reconnects and observers are stopped and awaited; then its folder is removed. `AppModel` gets one `stop()` for this. Turning demo mode on again while the old one is still stopping waits for it.
- **Observers of the whole system have one owner.** The screen lock, unlock and sleep observers and the sheet observer belong to the app delegate and are handed to the models; a second model registers none of its own.
- **Folders left by a quit or a crash.** Each demo folder has a marker file that the running app keeps locked. At the start the app removes only folders in its own private place that carry the marker and whose lock it can take. Making a folder and cleaning up exclude each other.
- **The type system helps.** `DemoComposition` takes no argument from the real graph except the Quit hook, so the demo model holds no reference to a real store, helper client or runtime.
- **What always follows the real model:** the control endpoint of `zeovpn`, termination and its cleanup, the unlock hint, reconnect, certificate dates and scheduled checks. None of this changes when demo mode is turned on.
- **Notifications wait.** The hold is in `NotificationDispatcher`; the planner keeps deciding what is still true and hears every event. While held, nothing is delivered, and notifications already shown are removed, because they can carry a real name. A post that was already on its way when the hold began checks it again after each wait, for the permission and for the system, and is withdrawn if it arrived late. On release, each reason that is still true is posted once: a VPN that needs the user, or one that dropped meanwhile and is still down. Other reasons that came up meanwhile and still hold (could not connect, automatic reconnect gave up, a certificate, failing checks) are posted too, so that none is lost, but they are not counted in Settings. The settings for these notifications and for the reconnect alerts (#85) decide as usual. A reason that ended meanwhile is dropped.
- **Turning demo mode on, in this order.** The hold starts; notifications already handed to macOS are waited for; all of the app's waiting and shown notifications are removed; macOS confirms that none is left; only then do the scenes show the demo model. Until then the switch is pending and the real VPNs are still shown. A post that waits for the user's answer to the permission question is not waited for: it has not reached macOS and meets the hold afterwards. If macOS has not answered after 5 seconds, demo mode does not start, the hold ends, and the group says "Could not clear the notifications. Try again." The hold otherwise ends only after the scenes show the real model again.
- **One source for the counts and the notifications.** The planner's record of the real VPNs answers both "how many need the user" and "how many dropped", and the same record decides what is posted on release, so the two cannot disagree. A drop counts only if it happened while demo mode was on and the VPN is still down; a reconnect that gives up after an earlier drop does not. A disconnect that the user asked for, also through `zeovpn`, is not a drop. The notification settings decide only what is posted, not what is counted.
- **Clicks on a notification.** One that still arrives while demo mode is on opens the main window on the examples and names no profile.
- **Windows and Quit stand above both models.** `ShownModel` owns them. A change of the shown model drops every pending request to open or bring forward a window. Quit asks on the surface in front, popover or main window, from the number of real connections alone: "Quit Zeo VPN Bar? This disconnects 2 of your own VPNs." Without a real connection it asks nothing; connected examples do not count. An accepted Quit ends the real model as today, and then the demo.
- **Logout, restart and shutdown** ask nothing, as today. The real connections are ended as today, and the next start removes the demo folder: at the quit, the demo may still be writing to it.
- **Source rules.** The tests that forbid an `EngineAdapter` conformance and other test-like parts in the app get exceptions for the `Demo` folder only. A new rule forbids the names of the live parts (`SystemKeychainBackend`, `PrivilegedHelperClient`, `CheckRunner()`, `ProfileStorePaths.production`, `SystemLoginItem`, `SystemNotificationDelivery`) inside that folder.

## Testing decisions

- **First proof: what is shown.** In demo mode every root view gets the demo model, compared by identity, and the demo graph is made of demo parts only. The test names every scene and every root view; a scene that is not in its list fails.
- **Second proof: what is called.** The real graph is built from recording parts, `SystemActions` included. Every action of every page is performed in demo mode; the recordings stay unchanged, apart from the real model's own scheduled work, which is stopped in this test.
- **Safety net: pictures.** With demo mode on, the popover, the menu bar icon, the main window and the Settings page are drawn; then the display names and connection states of the real model, its store message and one setting change, and newly drawn pictures must stay the same. Control: with demo mode off, the same change alters each of them. Each picture is of a new view, so this does not show what a view that is already open keeps across the switch. A view without a screen has no accessibility elements, so texts cannot be collected there: pictures do not cover texts for VoiceOver, help texts, window titles or what is scrolled away. That is why this is not the first proof.
- **Real life goes on.** With demo mode on: a real attempt connects, drops, reconnects and waits for the user; `zeovpn status` reports it; none of it changes the shown model.
- **Notifications.** Held, withdrawn, released once per reason that is still true (needs the user; dropped and still down), none with the setting turned off, none for a VPN that came back, none for a reason that has ended, also when demo mode is turned on and off twice.
- **Posts on their way.** One that waits for the permission and one that waits for the system, each across the start and across the end of the hold: at most one notification, and none during the hold.
- **Turning on.** A delivery that macOS delays keeps the switch pending, and the demo model is not shown before that notification is removed. One that never returns: demo mode stays off with the message, and held reasons that are still true are posted. An open permission question does not delay the switch.
- **Teardown.** Turned off during a connecting example, a running check and a waiting retry: everything stops before the folder goes, and no callback arrives later. A folder whose lock is held is left alone.
- **Switching.** On, off and on again gives the first examples again; no selection, draft, typed text or pending window request survives; the temporary folder is gone.
- **The counts in Settings.** They follow the real VPNs, singular and plural, and the group shows no name. A VPN that was already down before demo mode, one that came back and one disconnected with `zeovpn` are not counted. With all notification settings on, each reason counted at the end is posted once.
- **Quit.** With and without real connections, from the popover, the app's menu and a system request.
- **Pictures.** The render tests draw the examples, reusing their existing invented data where it fits.

## Milestone

### M1: Demo mode, safe and complete

- `ShownModel`, `SystemActions`, `AppModel.stop()`, `DemoComposition`, the examples, the Settings group with its counts, the held notifications, Quit, all tests above.
- `docs/usage.md` gets a section "Demo mode", with what it does not hide: other apps, other menu bar icons, and `zeovpn` in a terminal.
- Acceptance: all six examples.

## Possible later step

A menu "State" in the Demo group that puts one example into any state, for pictures of the rare ones. Left out for now.

## Decision Log

- **Replace, do not mask (user, 2026-12-30).** Masking needs a rule for every place that shows something, and each new place can miss it. A second model has nothing real to miss.
- **A second model, not a condition.** The model already gets everything it touches through `AppDependencies`. Rejected: a flag in the views, or swapping the stores inside the running model, which holds live connections.
- **Identity and recorded calls are the proof, pictures the safety net.** A list of changed fields cannot notice a field nobody added to it.
- **The switch is not stored.** A restart always shows the real VPNs, so nobody is left in demo mode by accident.
- **Demo mode does not start while a form is open.** macOS can take seconds to clear the notifications, and a form opened meanwhile would lose what was typed. Settings then says to close it first.
- **A notice about a certificate is stored as told only when it cannot have stayed unseen.** Otherwise a quit during demo mode could lose it. Rejected: taking the mark back at the quit, which could hold the quit up.
- **The label is in Settings only (user, 2026-12-30).** A mark elsewhere would be in the screenshots.
- **Trouble with a real VPN shows in Settings, as a number.** The user can look there; the popover, the icon and notifications stay clean. Rejected: showing it nowhere.
- **`zeovpn` stays real.** Scripts depend on it, and a demo answer could be taken for the truth.
- **Notifications wait instead of being dropped (user, 2026-12-30).** A VPN that needs the user must not be forgotten.
