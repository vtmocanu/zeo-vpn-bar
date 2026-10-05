# Zeo VPN Bar

A native macOS menu bar app for managing multiple concurrent OpenConnect and OpenVPN connections.

[![test](https://github.com/vtmocanu/zeo-vpn-bar/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/vtmocanu/zeo-vpn-bar/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/vtmocanu/zeo-vpn-bar)](https://github.com/vtmocanu/zeo-vpn-bar/releases)
[![license](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

<!-- Hero screenshot pending: docs/img/zeo-vpn-bar-menu.png should show multiple VPN profiles and their connection states. -->

## Quick Start

The app includes an OpenConnect adapter for AnyConnect-compatible and GlobalProtect gateway or portal profiles, profile editing, client-certificate import and Keychain-backed credentials. Current builds cannot connect because the live privileged helper is not enabled. OpenVPN has no engine yet. The privileged-helper daemon is a no-op until a build defines `ZEOVPN_LIVE_XPC` for the package targets and that build is signed, notarized, and approved. The separate [verification lane](docs/verification.md) exercises the engine without claiming live daemon availability.

```bash
git clone https://github.com/vtmocanu/zeo-vpn-bar.git
cd zeo-vpn-bar
devbox install
PATH="$PWD/.devbox/nix/profile/default/bin:$PATH" Scripts/build-unsigned-app.sh
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

The first build also builds the pinned OpenConnect stack (about 10 minutes; cached per user afterwards). It needs `pkg-config`, which `devbox install` provides, and Rosetta 2 on Apple Silicon for the stack's x86_64 self-test.

The Development build is universal for Apple Silicon and Intel. It embeds an ad hoc helper and launch-daemon property list at the production bundle paths, but it cannot register or contact the daemon: the live transport sits behind a compilation condition no build configuration defines, and the helper binary itself is a no-op without it. The debug-only fake in-process transport compiles into this build, but the app does not construct or use it.

## Foundation contracts

The stable profile model uses an opaque UUID, a validated display name, one backend discriminator, and ordered normalized endpoints:

```swift
let profile = try VPNProfile(
    displayName: "Example",
    backend: .openConnect,
    endpoints: [
        try VPNEndpoint(host: "vpn.example.com", port: 443),
    ]
)
```

Routes, DNS policy, credentials, and backend-specific options are intentionally absent from this foundation model. Of the profile-persistence, credential-storage, and runtime-coordination stack the app builds at launch, only the helper-side lease coordinator, which runs inside the privileged helper process rather than the app, is not constructed alongside it; see [Architecture](docs/architecture.md). Test targets define fake `EngineAdapter` conformances for their own use; none of them reaches a shipped build.

## Development

SwiftPM builds and tests the reusable modules. The committed Xcode project is the canonical app and helper assembler. The tests link the OpenConnect stack, so `task deps:openconnect` builds or reuses it before `swift test`.

```bash
devbox install
export PATH="$PWD/.devbox/nix/profile/default/bin:$PATH"
swift build
task deps:openconnect
swift test
Scripts/build-unsigned-app.sh
Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app
```

The Apple Development fixture lane and live daemon lane remain blocked. Live `SMAppService` LaunchDaemon acceptance requires a build that defines `ZEOVPN_LIVE_XPC` for the package targets, an appropriately signed and notarized app, administrator approval, and a dedicated test account; see [Signing configurations](Configurations/README.md) for build mechanics, or the PRD's ["M8 lane ledger"](prds/1-secure-application-foundation.md#m8-lane-ledger-2026-09-24) for current availability.

## Documentation

- [Installation](docs/installation.md)
- [Configuration](docs/configuration.md)
- [Architecture](docs/architecture.md)
- [Credential storage](docs/credentials.md)
- [Usage](docs/usage.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Signed verification](docs/signed-verification.md)
- [Changelog](CHANGELOG.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

## License

Zeo VPN Bar is available under the [MIT License](LICENSE).
