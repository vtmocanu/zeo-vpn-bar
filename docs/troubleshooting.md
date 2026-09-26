# Troubleshooting

## The menu bar icon does not appear

Confirm that the application is still running:

```bash
pgrep -fl ZeoVPNBar
```

Launch the canonical Development product:

```bash
Scripts/build-unsigned-app.sh
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

`open` hands launch to LaunchServices and does not attach to your terminal's stdio, and the app itself writes no console, stdio, or log output by design. If the icon still does not appear, check Console.app for a crash report instead.

## The package does not build

Confirm the active Swift toolchain:

```bash
swift --version
```

Zeo VPN Bar requires Swift 6.3 or newer and macOS 14 or newer.

## The Xcode product does not build

Confirm the selected Xcode and inspect the canonical project:

```bash
xcodebuild -version
xcodebuild -project ZeoVPNBar.xcodeproj -scheme ZeoVPNBar -configuration Development -showBuildSettings
```

The Development product intentionally disables signing. The `ZeoVPNBar-SignedIntegration` scheme is an Apple Development fixture without LLDB attachment. It cannot prove live daemon registration; see the signing configuration guide for the separate notarized live-lane prerequisites.

## The helper does not run

The embedded helper binary exits immediately unless it was built with `ZEOVPN_LIVE_XPC`, and no build configuration defines that condition, so unsigned and ad hoc builds cannot register or contact it. This is expected and must not be bypassed by weakening code-signing requirements.

## VPN connections

No VPN engine is installed. Every profile shows an engine-not-installed state and Connect is never offered, so connection failures cannot yet be diagnosed through the application.
