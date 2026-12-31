# Installation

## Requirements

- macOS 15 Sequoia or newer. On an older version macOS refuses to open the app and names the version that it needs
- Xcode 26.5 with Swift 6.3 or newer; CI is set up for Xcode 27.2 (Swift 6.4), and the package manifest refuses older Swift toolchains. Xcode 27.2 (Swift 6.4) defaults to the Swift Build system, which does not yet link the OpenConnect test bundle ([#7](https://github.com/vtmocanu/zeo-vpn-bar/issues/7)); until that is fixed, the tasks and scripts choose the native one themselves. If you call Swift yourself, use [Scripts/native-swift/swift](../Scripts/native-swift/swift) in place of `swift`
- [`devbox`](https://www.jetify.com/docs/devbox/installing-devbox), which provides `task` and the pinned `pkg-config` the OpenConnect stack build needs (`devbox install`)
- Rosetta 2 on Apple Silicon, for the OpenConnect stack's x86_64 self-test (`softwareupdate --install-rosetta`)

Open Xcode once after installing it, accept its licence and let it finish its setup. `xcodebuild -version` must then print a version. If it says that it needs Xcode, choose it with `sudo xcode-select -s /Applications/Xcode.app`, with the path of your Xcode.

## Build from source

This builds the unsigned app, which cannot connect to a VPN. For real connections, [build and sign it with your own Apple account](build-it-yourself.md) instead.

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

With no profiles yet, the main window shows a setup page with three steps. This build has no usable helper, so step 1 says that it is not included; you can still add and edit profiles. See [First run](usage.md#first-run).

The Development bundle contains `arm64` and `x86_64` app and helper binaries. The helper is embedded at `Contents/Resources/io.github.vtmocanu.zeo-vpn-bar.helper`, with its launch-daemon property list under `Contents/Library/LaunchDaemons`.
The separately verified OpenConnect runner is embedded under `Contents/Helpers`.
OpenConnect profile editing, certificate import and credential UI are present;
real app connections still need the live helper lane below.

This Development build omits `ZEOVPN_LIVE_XPC`, so it cannot register the daemon and its helper returns without starting a listener. The debug-only fake transport compiles into it, but the app does not construct or use it, and there is no signing fallback. The separate [signed local lane](live-helper-verification.md) supplies the live flag and has measured Apple Development registration, trusted helper health, and two OpenConnect tunnels up at the same time and torn down one after the other. In a separate build the user reported that one GlobalProtect login was saved, used again after a restart of the app, and forgotten. Other credential cases, the reverse disconnect order and negative/dedicated-account acceptance remain open; distribution acceptance is separate. See [Signing configurations](../Configurations/README.md) for build mechanics.

SwiftPM remains the reusable-module and unit-test path. The tests link the OpenConnect stack and one module needs its headers, so both tasks build or reuse it first, with the pinned tools on `PATH` as above:

```bash
task build
task test
```

There is no SwiftPM application executable. A packaged, notarized application is not available yet.

The debug root and Accessibility harnesses are separate SwiftPM executables
under `Tests/`. Build them as the desktop user with `task privileged:build`;
`task privileged:command` and `task privileged:accessibility` print the
user-assisted run commands. They are verification tools and do not enable
the shipped app's live helper. See [Verification](verification.md).

## Before you move or delete the app

If "Open Zeo VPN Bar when I log in" is on, turn it off on the Settings page first, so that macOS keeps no login item for an app that is gone. If the app is deleted already, look for it in System Settings, under Login Items. After moving the app, turn the setting on again from the new place.
