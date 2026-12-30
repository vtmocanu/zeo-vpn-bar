# Changelog

All notable changes to Zeo VPN Bar are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/). No version has been released yet.

## [Unreleased]

### Added

- A guide and a setting to build and sign Zeo with your own Apple account and your own app identifier. See [Build Zeo with your own Apple account](docs/build-it-yourself.md).
- `zeovpn status --json` says in `app.openedAtLogin` whether macOS opened the app at login. See [Usage](docs/usage.md).
- A password or passphrase that is half typed in the main window is emptied when the screen locks or the Mac goes to sleep, and a refused entry shows its reason next to its field. See [Typed text](docs/credentials.md#typed-text).
- In builds with routes, cards on the profile page for the routes and the names of a connection. See [Usage](docs/usage.md).
- A setting for the schedule that new checks start with. See [Usage](docs/usage.md).
- A badge on the menu bar shield, and a line in the popover, while the last result of a check is failed. See [Usage](docs/usage.md).
- In builds with routes: the popover says when two connected VPNs have routes for the same addresses, and which of them is used. See [Usage](docs/usage.md).
- A switch on each profile's page, "Show in menu bar popup", hides a VPN from the popover while it is idle. See [Usage](docs/usage.md).
- Notifications when automatic reconnect gives up, and when it has restored a connection that then held for one minute, the second with its own option on the Settings page. See [Settings and notifications](docs/usage.md#settings-and-notifications).
- A notification when a check starts failing: an option for each check with a schedule and an expected result, off by default, and one for all of them on the Settings page. See [Checks](docs/usage.md#checks).
- Notifications 45 and 7 days before a client certificate expires, with their own option on the Settings page. See [Settings and notifications](docs/usage.md#settings-and-notifications).
- A setting that shows or hides the letters in the menu bar icon; without them the icon stays narrow. See [Settings and notifications](docs/usage.md#settings-and-notifications).
- Open at login: an option on the Settings page starts the app in the menu bar after you log in. It shows the state that macOS reports, also after a change in System Settings. See [Settings and notifications](docs/usage.md#settings-and-notifications).
- Notifications when a VPN needs you to sign in, or drops or fails to connect, and a question before Quit in the popover or ⌘Q disconnects a VPN. A Settings page turns each of them on or off; profile names in notifications are off by default. See [Settings and notifications](docs/usage.md#settings-and-notifications).
- Menu bar app that builds profile storage, Keychain-backed credential storage, and profile-scoped runtime coordination at launch. See [Architecture](docs/architecture.md).
- Profile create, edit, endpoint validation, and delete UI in a main window, plus connect/disconnect controls. A profile whose engine is not available says so.
- Keychain credential remember, forget, and attempt-scoped replacement UI, including a locked-Keychain wait state.
- Privileged-helper status UI: install, remove, resume, and removal-recovery actions; default builds report the helper as not included, since among app builds only the signed local one defines `ZEOVPN_LIVE_XPC`.
- Recovery UI for corrupt or future-version profile storage and cleanup records.
- A `Taskfile.yml` is now the single source of truth for the quality gate (`task gate` runs everything CI runs, except the scan of the pinned OpenConnect stack against published vulnerabilities, which has its own workflow and a weekly run); CI jobs and `CONTRIBUTING.md` both call its targets instead of restating commands, and `devbox.json` pins the local `go-task` and `gitleaks` versions to match CI.
- Every CI job triggers on push to `main`, on pull requests, and on manual dispatch; push and pull-request runs are skipped while the repository is private, since private-repository Actions minutes are billed; these conditions stop applying once it is public, and `task gate` runs the same checks locally in the meantime, except that vulnerability scan.
- CI repository secret scan: a pinned, checksum-verified `gitleaks` binary scans full history, including merge resolutions, with its own planted-key self-controls (`Scripts/scan-secrets.sh`).
- A local, name-free private-content scanner (`Scripts/check-private-content.sh`) that checks file contents, paths, commit messages, and author/committer identities against a pattern file kept outside the repository, ahead of the repository going public; its self-test also runs in CI with fake literals only (`private-content-scanner` job).
- A `zeovpn` command-line tool in `Contents/Helpers` reads the running app's state from a terminal: `zeovpn status [--json]`, `zeovpn logs [--follow] [--json] [PROFILE]`, and `zeovpn connect` / `zeovpn disconnect PROFILE`, which wait for the final state, with distinct exit statuses. It talks only to the running app over a same-user socket and never to the privileged helper. See [Usage](docs/usage.md#command-line).
- In builds that apply VPN DNS, `zeovpn status` shows each connection's DNS state, why it is held, and which pushed servers or domains were left out. See [Usage](docs/usage.md#command-line).
- `zeovpn profile add` creates an OpenConnect profile from settings that are not secret (name, protocol, endpoints, username, server pins), through the editor's own checks and Save; passwords and certificates are still added in the app. See [Usage](docs/usage.md#command-line).
- `zeovpn helper install` and `zeovpn helper remove` install and remove the privileged helper exactly as the app's Install Helper and Remove Helper do, and wait for the result with distinct exit statuses for scripts: `install --no-wait` exits 4 when macOS needs approval in System Settings, and removal is refused while any profile has an attempt. `zeovpn status --json` reports the helper state as a machine token. Concurrent installs from the window and commands now register once. See [Usage](docs/usage.md#command-line).
- `zeovpn helper resume` resumes a paused helper exactly as the app's Resume Helper does. A helper installed again after a removal comes back paused, so `zeovpn helper install` now ends refused (exit 5) with the helper `paused` and names the resume command, instead of failing. See [Usage](docs/usage.md#command-line) and issue #31.
- `zeovpn profile show [--json] PROFILE` prints one profile's settings that are not secret (name, protocol, GlobalProtect entry, group, username, endpoints, server pins); it never prints a secret or says whether a password is saved. See [Usage](docs/usage.md#command-line).
- Two local fixture gateways for unattended app-level checks, with published dummy credentials, and a one-time `Scripts/setup-live-fixtures` that creates or adopts their profiles and asks you to type the dummy password in the app once. See [Verification](docs/verification.md#local-fixture-gateways).
- `zeovpn quit [--timeout SECONDS] [--json]` quits the running app exactly as its menu's Quit does and waits until the process has exited: exit 0 once it is gone, 75 if it did not quit in time. Waiting commands and log follows end as with the menu's Quit. See [Usage](docs/usage.md#command-line).
- Attempt tokens for scripts: `zeovpn connect --json-lines` prints the token of the attempt it asked for, each state and the result, one JSON object per line; `zeovpn disconnect --attempt TOKEN` acts only on that attempt and `zeovpn quit --expect-attempt TOKEN` quits only while that attempt is the only one and waits for a sign-in answer, otherwise exit 7 with nothing changed (5 when another quit or a helper removal is under way). `zeovpn status --refresh --json` gives the helper's lease count when its read found the helper ready. See [Usage](docs/usage.md#command-line).
- An unattended live session for contributors (`task live:session`): one sudo password runs the root lanes, installs the reviewed app and helper, runs the checks against the fixture gateways (connect, needs-input cancel, two at once, quit while waiting, helper leases) and verifies the host is restored, with private evidence and a shareable summary. An optional `--real-gateways` step tries your own profiles without affecting the grade. See [Verification](docs/verification.md#unattended-live-sessions).
- `zeovpn status --refresh` has the app read the helper again before it answers, instead of reporting its last reading; it only reads and never registers, installs or removes the helper. A read the app cannot finish in time exits 75, never reports the earlier reading. See [Usage](docs/usage.md#command-line).

- Automatic reconnect: a profile option, off by default, that starts a new connection when an established one ends because the network failed. It makes up to 5 tries with a growing pause, and at most 10 tries and 2 sign-in attempts in an hour. The popover and the profile page show the retry with Cancel, or why it stopped. `zeovpn status` reports it too, and `zeovpn disconnect` cancels a waiting one. See [Usage](docs/usage.md#automatic-reconnect).
- The profile editor shows the name and expiry date of the client certificate. From 45 days before it expires, the editor, the profile page and the popover show a warning. For a certificate imported earlier, choose Show details and enter its passphrase once. See [Usage](docs/usage.md).
- The menu bar icon shows a letter for each connected profile: solid when the tunnel is up, dashed while it connects or reconnects, at most three and then a count. The letter can be chosen in the profile editor. The icon is wider while something is connected; see [Troubleshooting](docs/troubleshooting.md#the-menu-bar-icon-disappears-when-a-vpn-connects) if the menu bar has no room for it. See [Usage](docs/usage.md).
- Redesigned main window: the sidebar shows each profile's status mark and state, and a profile's page opens with a status card that says what is happening, why and what to do next. A failed connection shows its cause with a next step, and pending deletions show the outcome of each cleanup step. New Profile moved from the toolbar to the end of the sidebar. See [Usage](docs/usage.md).
- First-run setup: without profiles, the main window shows three steps with their real state: install the helper, add your first VPN (GlobalProtect or AnyConnect compatible), and connect from the menu bar. See [Usage](docs/usage.md#first-run).
- Helper page and storage recovery: Helper in the sidebar opens a page with the privileged helper's state, what it means and the next step; it replaces the lines above every profile. A profile's page mentions the helper only while it prevents connecting. Damaged or unreadable storage is shown as one block per problem, with the same actions as before. See [Usage](docs/usage.md).
- Checks that you define for this Mac: look a name up, ask a resolver, or open a connection, with an optional expected result and an optional schedule. They run without privileges and change nothing. See [Usage](docs/usage.md#checks).
- `zeovpn profile rename [--json] PROFILE NEW-NAME` changes a profile's name and nothing else, also while it is connected. It is refused while the profile is open in the editor. See [Usage](docs/usage.md#command-line).

### Changed

- A Disconnect that comes right after a Connect, before the connection attempt exists, now stops it. Before, the profile connected anyway. A `zeovpn connect` that is waiting then ends refused (exit 5).
- The menu bar icon opens a popover instead of a text menu: one row per profile with a status mark, its state in plain words, a switch to connect and disconnect, and a button when the profile needs you. The icon itself shows whether a profile is connected, needs you or has failed. See [Usage](docs/usage.md).
- The profile editor has two tabs, General and Sign-in and trust. Servers can be reordered with buttons or by dragging, invalid fields are marked as you type and counted in the footer, and Save and connect saves a profile and starts its connection in one step. See [Usage](docs/usage.md).
- Saving a profile imports a chosen client certificate file first. Before, Save closed the editor and kept the old certificate without a warning. If the import fails, nothing is saved and the editor stays open with the reason. See [Credentials](docs/credentials.md#client-certificate-import).
- Selecting another profile closes an open Delete question. Before, the question could stay open and switch to the newly selected profile, so confirming it would have deleted that one. The Retry Anyway question of a pending deletion closes the same way.
- Once the app accepts a quit (the menu's Quit or `zeovpn quit`), it starts no new connection from the menu or the tool until it exits; the menu says the app is quitting.
- The cleanup manifest schema moved to v2 to add a lease-intent ledger. An older build reads a v2 manifest as corrupt.
- Display names and credential-slot labels reject U+2028 and U+2029. A schema-v1 store that already holds such a name now loads in recovery; if its backup holds the same name, diagnostic export is the only recovery path.

### Fixed

- The tabs of the profile editor moved when you clicked them, and the first one had a box around it. They now stay where they are, the editor opens with the keyboard in the name field, and the arrow keys go from tab to tab.
- The small buttons in the popover, such as "3 hidden" and "Details", were blue on a translucent background and hard to read. They now have the colour of the other text, on a shape of their own.
- A VPN server can no longer give the tunnel the address of one of this Mac's DNS servers or routers. The connection ends with the message about invalid network settings.
- The privileged helper keeps its copy of the VPN runner private until the copy has passed its signature check, and refuses a runner file with a second hard link.
- A second copy of the app, or the app in another user's session, can no longer stop a VPN of the first copy by cleaning up its helper lease or by removing the helper. Remove Helper and Resume Helper say when another copy is in the way.
- A saved password or certificate passphrase is used only for the servers and pins it was saved for. After a change of either, Connect asks again, says why, and names the servers. Passwords saved before this version are asked for once more. See [Credential storage](docs/credentials.md#saved-for-its-servers).
- A client certificate file that macOS cannot handle no longer ends the app and its VPNs: the file is checked in a separate process, and only that import fails, with a message. A check that takes longer than 30 seconds is stopped. Covered by automated tests; not yet tried with such a file in a signed build.
- Retry Cleanup pressed twice, or together with Connect: a late failure of one request no longer shows "cleanup pending" or ends the new connection when the other request has already finished the cleanup.
- Opening the app again from Finder or Spotlight while it runs shows its main window; before, nothing appeared (#96).
- Quit in the popover and `zeovpn quit` end the app also while a form, a sheet or a dialog is open. Before, the app could keep running and refuse every new connection until it was restarted. A quit request from macOS is no longer ignored because of a sheet or a confirmation dialog that is already open; the panel for exporting a diagnostic file is not covered. Quit and ⌘Q now ask first if a form has unsaved changes. See [Settings and notifications](docs/usage.md#settings-and-notifications).

### Known limitations

- OpenVPN profiles cannot connect: only the OpenConnect engine exists.
- Default builds omit the live privileged helper, so no profile can connect in them. The explicit signed local build enables it; see [local verification](docs/live-helper-verification.md).
- A VPN's routes and DNS are reported but not applied, except in a separate route build, where DNS also needs an administrator's approval.
- Distribution signing and notarization are not done, and some acceptance checks of the live helper are still open; see [local verification](docs/live-helper-verification.md) and the PRD's ["M8 lane ledger"](prds/1-secure-application-foundation.md#m8-lane-ledger-2026-09-24).
- Launching a second instance of the app is not prevented. Only the first instance serves the command-line endpoint. While one copy is removing the helper, another cannot resume it.
- `zeovpn logs --follow` follows helper lines best-effort: a repeated identical helper line that leaves the helper's retained window unchanged is not shown.
- Removing a retained copy of a restored, previously damaged profile-storage or cleanup-records file works only in the same session; it does not resurface after a relaunch.
