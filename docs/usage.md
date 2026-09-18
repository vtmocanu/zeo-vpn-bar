# Usage

Build and launch the current application skeleton with:

```bash
Scripts/build-unsigned-app.sh
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

A shield icon appears in the macOS menu bar. The menu displays the application version, an explicit backend-not-installed message, and a Quit action.

The embedded helper is a nonfunctional product skeleton. Unsigned and ad hoc builds do not register it or create a live XPC connection.

Connection controls, profile editing and persistence, credential storage, concurrent tunnel management, status reporting, and notifications are not implemented yet.
