# Usage

Build and launch the current application with:

```bash
Scripts/build-unsigned-app.sh
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

A shield icon appears in the macOS menu bar. Its menu shows, in order: the application version; the profile-store state ("Loading profiles…", "Profile storage needs attention", or "No profiles" when the store is ready and empty); one status line per profile ("`<name>` · Disconnected" for an OpenConnect profile, "`<name>` · OpenVPN engine not installed" for an OpenVPN one); a pending-deletion count when one exists; the privileged-helper status line ("Helper: not included in this build" in every current build); "Open Zeo VPN Bar…"; and Quit (⌘Q).

"Open Zeo VPN Bar…" opens the main window: a sidebar of profiles and pending deletions, a New Profile button, and a detail pane for the selected item. From there you can:

- Create a profile: name, engine (OpenConnect or OpenVPN, fixed once created), and one to sixteen ordered host/port endpoints, with a field-specific error next to any invalid entry. Editing a profile can change everything but the engine.
- Delete a profile, which stops any attempt and moves it out of the catalog into a pending-deletion tombstone right away; removing its saved credentials and helper lease runs afterward, so a saved credential can outlive the deleted profile until that cleanup finishes.
- Configure AnyConnect-compatible or GlobalProtect settings, full server pins, an optional username or AnyConnect authentication group, and an AnyConnect client certificate. Portal mode requires every possible returned gateway host to be listed as an endpoint.
- Forget or replace saved credentials. Remember choices belong to the Connect prompt; the profile editor does not store passwords.
- Install, remove, resume, or recover the privileged helper, once a build includes the live helper lane.
- Restore or discard damaged profile-storage or cleanup records, and remove a retained copy of a restored file; removing that copy only works in the same session, not after a relaunch.

The embedded helper binary exits immediately unless the build defines `ZEOVPN_LIVE_XPC`, so every current build reports "not included in this build" and offers no helper actions; see [Signed verification](signed-verification.md). No connect action is available yet either: OpenVPN has no engine, and the OpenConnect engine needs the privileged helper, so Connect never appears; see [Architecture](architecture.md). Nothing can actually connect yet, and notifications are not implemented. Launching a second instance of the app is not prevented.

In a build with a usable helper, Connect offers a secure prompt for any missing
login password or certificate passphrase. Remember starts unchecked, except
when replacing an existing saved credential. Gateway challenges show
**Requested by the VPN server** and fixed text/password/select controls;
second-factor answers are not saved. Connected profiles show host addresses
and MTU separately from **Received, not applied** routes and DNS metadata.
Diagnostics show the current attempt's bounded lines and clear when it ends.
Those paths are verified in the separate [local lane](verification.md);
the current Development app does not provide the helper needed to reach them.

## Command line

The app bundle ships a `zeovpn` tool at `ZeoVPNBar.app/Contents/Helpers/zeovpn`. It reads the running app's state from a terminal, connects and disconnects profiles, and creates profiles; it adds no capability the menu and window do not already have, and it never talks to the privileged helper. To put it on your `PATH`, link it, for example `ln -s /Applications/ZeoVPNBar.app/Contents/Helpers/zeovpn ~/bin/zeovpn`.

```bash
zeovpn status            # every profile, its state and, while connected, its interface and received settings
zeovpn status --json     # the same as one JSON document with sorted keys
zeovpn logs              # the current attempt's retained diagnostic lines, every profile
zeovpn logs "Profile A"  # one profile, by exact display name or profile ID
zeovpn logs --follow "Profile A"   # keep printing new lines until Ctrl-C or the app quits
zeovpn logs --follow --json        # one JSON object per line
zeovpn connect "Profile A"         # start an attempt and wait until it is final
zeovpn disconnect "Profile A"      # cancel or disconnect and wait until it is final
zeovpn profile add --protocol globalprotect --gp-entry gateway \
  --endpoint vpn.example.com --username user --pin pin-sha256:...  "Profile C"   # create a profile
```

`status` shows the same state wording as the menu, plus a stable machine token per state in `--json` (`disconnected`, `connecting`, `waitingForCredentials`, `waitingForChallenge`, `waitingForKeychain`, `finalizingCredentials`, `connected`, `connectedWithPersistenceWarning`, `disconnecting`, `cleanupPending`, `failed`) and a cause token for `failed`. Route and DNS reports are not part of `status` yet.

`logs` prints what the details view shows: at most the last 16 redacted lines of the current attempt, which clear when it ends. `--follow` marks when an attempt ends and a new one starts, lines that arrived faster than the app retains them, and updates dropped because the terminal fell behind. It runs until Ctrl-C or until the app quits, which ends it with status `0`; a connection that drops without the app ending the follow (for example a crash) exits `76`. Lines produced in the app are followed exactly. Helper lines reach the app only as a polled window of the helper's last 16 lines, so following them is best-effort: the tool says "some helper lines may be missing" when the window moved past everything already printed, but a repeated identical helper line that leaves the window unchanged is not shown, and repeated text can hide lines that arrived between two polls.

A profile name that more than one profile shares is refused with their IDs; use an ID instead.

`connect` and `disconnect` do exactly what the menu's Connect, Cancel and Disconnect do, with the same checks: if the menu would not offer Connect, `connect` says why in the menu's words and starts nothing. Both print each state of the attempt they act on and wait until it is final; Ctrl-C stops the waiting, never the attempt. When the attempt needs a password, a sign-in answer or Keychain access, the tool says so once per request ("needs input in the app") and the answer is given in the app's own prompt: open Zeo VPN Bar and select the profile. The tool never reads or prints a secret. `--json` prints only the final result. A second `connect` while an attempt runs is refused; a `disconnect` aimed at an attempt that has since been replaced is refused rather than ending the newer one.

Exit statuses for `connect` and `disconnect`: `0` the requested state was reached (connected, or disconnected); `2` the attempt failed, including a cancel from the app; `3` cleanup is still owed; `4` a `connect` ended disconnected without connecting; `5` the app would not start the action; `6` the profile was deleted in the app while waiting. If the app quits first the tool exits `75`.

`profile add` creates one OpenConnect profile exactly as the editor's Save does, with the same checks and messages. It takes only settings that are not secret: the name (the one operand), `--protocol anyconnect|globalprotect` (required), `--gp-entry portal|gateway` (GlobalProtect), `--group` (AnyConnect authentication group), `--username`, `--endpoint HOST[:PORT]` (repeat for failover, in order; the port defaults to 443; write an IPv6 address in brackets, `[2001:db8::1]:443`) and `--pin` (repeat for up to 4 server public-key pins). Each option takes its value as the next argument, and a value that starts with a dash is refused, so a forgotten value never swallows the next option. Passwords, certificate passphrases and client certificates are never accepted here: add them in the app, which asks for the password at the first connect. The new profile is Disconnected. The command prints its name and ID (`--json` prints `id`, `name` and `nameShared`); scripts should keep the ID. A name another profile already uses is allowed, as in the editor, and the tool warns that name selectors for it are now ambiguous. Creating a profile is the only command that changes saved data.

Exit statuses for `profile add`: `0` created; `64` wrong command line, or a value longer than 1024 bytes, more than 32 endpoints or 8 pins, or a request over 64 KiB (nothing is sent); `65` a value failed the editor's checks (each one is listed in the editor's wording; `--json` prints one object with `fieldErrors`); `5` the app will not create a profile now (profile storage is unavailable, cleanup records need recovery, or the profile limit is reached); `73` the app could not save the profile; `75` the app is busy, still loading, or did not answer in time; `76` a different app version, or an unreadable answer. After `73`, `75` or `76` the profile may or may not exist: check `zeovpn status` for it before trying again, since a retry could create a second one.

Exit statuses: `0` success; `64` wrong command line; `65` no profile has that name or ID, or the name is ambiguous; `69` the app is not running; `71` a system call failed; `75` the app is busy, still loading its profiles, or did not answer in time (try again); `76` the tool and the app are different versions, or the answer could not be read; `77` the control endpoint is not private to this user.

The tool connects to a socket that only the running app creates, in a `0700` directory under the per-user Darwin directory (`getconf DARWIN_USER_DIR`). The app accepts only processes running as the same user, and so does the tool, so any process running as you can read this status and these diagnostics, can connect and disconnect saved profiles (using credentials the app already holds, which changes this Mac's network state through that profile), and can create profiles (which holds no credential until you enter one in the app); nothing else can. That process could already quit the app; checking the caller's code signature would not narrow this, since it could run the bundled tool. One app instance serves the endpoint at a time: a second instance, including a Development build next to an Integration build, leaves it to the first.
