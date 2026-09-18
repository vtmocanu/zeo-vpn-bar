# Troubleshooting

## The menu bar icon does not appear

Confirm that the application is still running:

```bash
pgrep -fl ZeoVPNBar
```

Launch the canonical Development product from Terminal to see errors:

```bash
Scripts/build-unsigned-app.sh
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

## The package does not build

Confirm the active Swift toolchain:

```bash
swift --version
```

Zeo VPN Bar requires Swift 6 or newer and macOS 14 or newer.

## The Xcode product does not build

Confirm the selected Xcode and inspect the canonical project:

```bash
xcodebuild -version
xcodebuild -project ZeoVPNBar.xcodeproj -scheme ZeoVPNBar -configuration Development -showBuildSettings
```

The Development product intentionally disables signing. The `ZeoVPNBar-SignedIntegration` scheme is an Apple Development fixture without LLDB attachment. It cannot prove live daemon registration; see the signing configuration guide for the separate notarized live-lane prerequisites.

## The helper does not run

The current embedded helper is a product skeleton. Unsigned and ad hoc builds cannot register or contact it. This is expected and must not be bypassed by weakening code-signing requirements.

## VPN connections

VPN connection management is not implemented yet. Connection failures cannot yet be diagnosed through the application.
