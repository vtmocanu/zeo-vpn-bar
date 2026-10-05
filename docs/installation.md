# Installation

## Requirements

- macOS 14 Sonoma or newer
- macOS 15 or newer for client-certificate import and replacement
- Xcode 26.5 or newer with Swift 6.3 or newer; CI builds with Xcode 26.5 (Swift 6.3.2), and the package manifest refuses older Swift toolchains
- `devbox`, which provides the pinned `pkg-config` the OpenConnect stack build needs (`devbox install`)
- Rosetta 2 on Apple Silicon, for the OpenConnect stack's x86_64 self-test (`softwareupdate --install-rosetta`)

## Build from source

If the repository is private, cloning requires GitHub access to it.

The committed Xcode project is the canonical app and helper assembler. Build the unsigned universal Development product with:

```bash
git clone https://github.com/vtmocanu/zeo-vpn-bar.git
cd zeo-vpn-bar
devbox install
export PATH="$PWD/.devbox/nix/profile/default/bin:$PATH"
Scripts/build-unsigned-app.sh
Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app
```

The first build also builds the pinned OpenConnect stack the runner links (about 10 minutes) and caches it per user under `~/Library/Caches/zeo-vpn-bar/openconnect/`; later builds reuse it.

Launch it with:

```bash
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

The Development bundle contains `arm64` and `x86_64` app and helper binaries. The helper is embedded at `Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper`, with its launch-daemon property list under `Contents/Library/LaunchDaemons`.
The separately verified OpenConnect runner is embedded under `Contents/Helpers`.
OpenConnect profile editing, certificate import and credential UI are present;
real app connections still need the live helper lane below.

This build is unsigned or ad hoc and cannot register the daemon: the helper binary exits immediately unless it was built with `ZEOVPN_LIVE_XPC`, and no build configuration defines that condition. The debug-only fake in-process transport compiles into it, but the app does not construct or use it, and there is no signing fallback. Apple Development signing can validate a future non-daemon XPC fixture, but it is insufficient to claim live `SMAppService` LaunchDaemon registration. Live acceptance requires a build that defines `ZEOVPN_LIVE_XPC` for the package targets, an appropriately signed and notarized app, administrator approval, and a dedicated test account; see [Signing configurations](../Configurations/README.md) for build mechanics, or the PRD's ["M8 lane ledger"](../prds/1-secure-application-foundation.md#m8-lane-ledger-2026-09-24) for current availability.

SwiftPM remains the reusable-module and unit-test path. The tests link the OpenConnect stack, so build or reuse it first, with the pinned tools on `PATH` as above:

```bash
swift build
task deps:openconnect
swift test
```

There is no SwiftPM application executable. A packaged, notarized application is not available yet.

The debug root and Accessibility harnesses are separate SwiftPM executables
under `Tests/`. Build them as the desktop user with `task privileged:build`;
`task privileged:command` and `task privileged:accessibility` print the
user-assisted run commands. They are verification tools and do not enable
the shipped app's live helper. See [Verification](verification.md).
