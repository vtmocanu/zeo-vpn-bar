# Zeo VPN Bar

A native macOS menu bar app for managing multiple concurrent VPN connections. OpenConnect works today. OpenVPN is in special test builds only; see [OpenVPN](docs/openvpn.md). Zeo needs macOS 15 Sequoia or newer.

[![test](https://github.com/vtmocanu/zeo-vpn-bar/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/vtmocanu/zeo-vpn-bar/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/vtmocanu/zeo-vpn-bar)](https://github.com/vtmocanu/zeo-vpn-bar/releases)
[![license](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme-menu-dark.png">
    <img src="docs/img/readme-menu-light.png" width="360" alt="The menu bar popup with four example VPNs: one connected, one with a question from its server, one that failed, and one connecting">
  </picture>
</p>
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/readme-window-dark.png">
    <img src="docs/img/readme-window-light.png" width="960" alt="The main window with the example VPNs in the sidebar and the page of the connected one, with its connection details">
  </picture>
</p>

The VPNs in these pictures are examples.

## Get Zeo

There is no ready download yet. You can build Zeo on your own Mac and sign it with your own Apple account; with a free account you build it again every 7 days. See [Build Zeo with your own Apple account](docs/build-it-yourself.md).

## Quick Start

The app includes an OpenConnect adapter for AnyConnect-compatible and GlobalProtect gateway or portal profiles, profile editing, client-certificate import and Keychain-backed credentials. Default builds omit the live helper. The explicit [signed local lane](docs/live-helper-verification.md) enables it. Measured there: two OpenConnect tunnels up at the same time and torn down one after the other. In a separate build the user reported that one GlobalProtect login was saved, used again after a restart of the app, and forgotten. Builds do not apply a VPN's routes or DNS unless a separate route build is made, and DNS there also needs an administrator's approval. The OpenVPN engine is only in a signed test build: the [build with your own Apple account](docs/build-it-yourself.md) with `ZEOVPN_ROUTE_SLICE=1 ZEOVPN_OPENVPN=1` added. It has not been tried with a real VPN server; see [OpenVPN](docs/openvpn.md). There is no packaged release. The separate [verification lane](docs/verification.md) exercises the engine independently.

```bash
git clone https://github.com/vtmocanu/zeo-vpn-bar.git
cd zeo-vpn-bar
devbox install
PATH="$PWD/.devbox/nix/profile/default/bin:$PATH" Scripts/build-unsigned-app.sh
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

The first build also builds the pinned OpenConnect stack (about 10 minutes; cached per user afterwards). It needs `pkg-config`, which `devbox install` provides, and Rosetta 2 on Apple Silicon for the stack's x86_64 self-test.

The Development build is universal for Apple Silicon and Intel. It embeds an ad hoc helper and launch-daemon property list at the production bundle paths, but it omits the live flag and cannot register or contact the daemon; its helper returns without starting a listener. The debug-only fake in-process transport compiles into this build, but the app does not construct or use it. The signed local lane is a separate task.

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

Routes, DNS policy and credentials are intentionally absent from this model; settings of one backend are in an optional `backendExtension`. Of the profile-persistence, credential-storage, and runtime-coordination stack the app builds at launch, only the helper-side lease coordinator, which runs inside the privileged helper process rather than the app, is not constructed alongside it; see [Architecture](docs/architecture.md). Test targets define fake `EngineAdapter` conformances for their own use; none of them reaches a shipped build.

## Development

SwiftPM builds and tests the reusable modules. The committed Xcode project is the canonical app and helper assembler. The tests link the OpenConnect stack, and one module needs its headers, so `task deps:openconnect` builds or reuses it before `swift build`. With Xcode 27.2, plain `swift build` and `swift test` do not work with that stack yet ([#7](https://github.com/vtmocanu/zeo-vpn-bar/issues/7)); [Scripts/native-swift](Scripts/native-swift) first on `PATH`, as below, selects the build system that does.

```bash
devbox install
export PATH="$PWD/Scripts/native-swift:$PWD/.devbox/nix/profile/default/bin:$PATH"
task deps:openconnect
swift build
swift test
Scripts/build-unsigned-app.sh
Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app
```

The Apple Development fixture and live daemon lanes have separate acceptance controls. The local signed lane has measured registration, trusted health, and two OpenConnect tunnels up at the same time and torn down one after the other. In a separate build the user reported that one GlobalProtect login was saved, used again after a restart of the app, and forgotten. Other credential cases, the reverse disconnect order, the remaining negative and dedicated-account controls and distribution acceptance are still open. See [Signing configurations](Configurations/README.md) for build mechanics and [local verification](docs/live-helper-verification.md) for the measured scope.

## Documentation

- [Installation](docs/installation.md)
- [Build Zeo with your own Apple account](docs/build-it-yourself.md)
- [Configuration](docs/configuration.md)
- [Architecture](docs/architecture.md)
- [Credential storage](docs/credentials.md)
- [Usage](docs/usage.md)
- [OpenVPN: import a file and connect](docs/openvpn.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Replacing your own DNS setup](docs/replacing-other-dns.md)
- [Signed verification](docs/signed-verification.md)
- [Changelog](CHANGELOG.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

## License

Zeo VPN Bar is available under the [MIT License](LICENSE).

The app also contains code by others, under their own licenses: the libraries of the [OpenConnect engine](ThirdParty/LICENSES.md) and, in a build that has it, of the [OpenVPN engine](ThirdParty/openvpn/LICENSES.md). Both lists say where the source code is. The app has the same lists and texts in `Contents/Resources/ThirdPartyLicenses`.

"OpenVPN" is a trademark of OpenVPN Inc. Zeo is not affiliated with OpenVPN Inc.
