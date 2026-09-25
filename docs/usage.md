# Usage

Build and launch the current application with:

```bash
Scripts/build-unsigned-app.sh
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

A shield icon appears in the macOS menu bar. Its menu shows, in order: the application version; the profile-store state ("Loading profiles…", "Profile storage needs attention", or "No profiles" when the store is ready and empty); one status line per profile ("`<name>` · `<backend>` engine not installed" today, since no engine is installed); a pending-deletion count when one exists; the privileged-helper status line ("Helper: not included in this build" in every current build); "Open Zeo VPN Bar…"; and Quit (⌘Q).

"Open Zeo VPN Bar…" opens the main window: a sidebar of profiles and pending deletions, a New Profile button, and a detail pane for the selected item. From there you can:

- Create or edit a profile: name, engine (OpenConnect or OpenVPN), and one to sixteen ordered host/port endpoints, with a field-specific error next to any invalid entry.
- Delete a profile, which stops any attempt and removes its saved credentials and helper lease before the profile leaves the catalog.
- Remember, forget, or replace a saved credential once a shipped engine declares credential slots for that profile.
- Install, remove, resume, or recover the privileged helper, once a build includes the live helper lane.
- Restore or discard damaged profile-storage or cleanup records, and remove a retained copy of a file that was restored.

The embedded helper binary exits immediately unless the build defines `ZEOVPN_LIVE_XPC`, so every current build reports "not included in this build" and offers no helper actions; see [Signed verification](signed-verification.md). No connect action is available yet either: every profile's engine is not installed, so Connect never appears; see [Architecture](architecture.md). No VPN engine is installed, so nothing can actually connect, and notifications are not implemented.
