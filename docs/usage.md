# Usage

Build and launch the current application skeleton with:

```bash
Scripts/build-unsigned-app.sh
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

A shield icon appears in the macOS menu bar. The menu displays the application version, an explicit backend-not-installed message, and a Quit action.

The embedded helper is a nonfunctional product skeleton. Unsigned and ad hoc builds do not register it or create a live XPC connection.

Connection controls, profile editing, and status reporting have no UI yet, so the menu stays static as described above. Profile persistence, Keychain-backed credential storage, and profile-scoped runtime coordination exist as library modules, but the shipped app does not construct or call any of them yet; see [Architecture](architecture.md). No VPN engine is installed, so nothing can actually connect, and notifications are not implemented.
