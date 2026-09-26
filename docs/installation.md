# Installation

## Requirements

- macOS 14 Sonoma or newer
- Xcode 26.5 or newer with Swift 6.3 or newer; CI builds with Xcode 26.5 (Swift 6.3.2), and the package manifest refuses older Swift toolchains

## Build from source

While the repository is private, cloning it needs GitHub access to the repository; without it, `git clone` fails.

The committed Xcode project is the canonical app and helper assembler. Build the unsigned universal Development product with:

```bash
git clone https://github.com/vtmocanu/zeo-vpn-bar.git
cd zeo-vpn-bar
Scripts/build-unsigned-app.sh
Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app
```

Launch it with:

```bash
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

The Development bundle contains `arm64` and `x86_64` app and helper binaries. The helper is embedded at `Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper`, with its launch-daemon property list under `Contents/Library/LaunchDaemons`.

This build is unsigned or ad hoc and cannot register the daemon: the helper binary exits immediately unless it was built with `ZEOVPN_LIVE_XPC`, and no build configuration defines that condition. The debug-only fake in-process transport compiles into it, but the app does not construct or use it, and there is no signing fallback. Apple Development signing can validate a future non-daemon XPC fixture, but it is insufficient to claim live `SMAppService` LaunchDaemon registration. Live acceptance requires a build that defines `ZEOVPN_LIVE_XPC` for the package targets, an appropriately signed and notarized app, administrator approval, and a dedicated test account; see [Signing configurations](../Configurations/README.md) for build mechanics, or the PRD's ["M8 lane ledger"](../prds/1-secure-application-foundation.md#m8-lane-ledger-2026-09-24) for current availability.

SwiftPM remains the reusable-module and unit-test path:

```bash
swift build
swift test
```

There is no SwiftPM application executable. A packaged, notarized application is not available yet.
