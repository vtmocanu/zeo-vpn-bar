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

## What works today

There are three kinds of builds, all from this source:

| Build | What it can do |
|---|---|
| Unsigned (Quick Start below) | Look around: add and edit profiles, import a client certificate, define checks, and see example VPNs. **It cannot connect to a VPN.** |
| [Signed with your own Apple account](docs/build-it-yourself.md) | Connects AnyConnect-compatible and GlobalProtect VPNs, also at the same time, and saves passwords in the Keychain if you ask for it. It installs the VPN's routes that pass its checks, and applies the VPN's DNS settings once you have [approved them](docs/approve-names.md). |
| Signed, as a test build with OpenVPN | The same, and it is written to import `.ovpn` files and connect with them. **The app itself has never connected with OpenVPN, not even to a test server.** See [OpenVPN](docs/openvpn.md). In every other build OpenVPN profiles cannot connect. |

How far this has been tried: two OpenConnect tunnels at the same time, and one GlobalProtect password that was saved, used again after a restart of the app, and forgotten, all with builds signed with the project's own Apple account. Building with another Apple account, and installing an app with its own identifier, have not been tried. The records are in [local verification](docs/live-helper-verification.md).

The code that installs a VPN's routes and uses its names is now in every build. Earlier test builds ran it with two real VPNs side by side, and passed root tests with test servers. **The root tests of this version have not run yet**, and nobody has approved a real VPN's names in the app yet.

Also in the app: [automatic reconnect](docs/usage.md#automatic-reconnect), [checks](docs/usage.md#checks) that look up a name, open a connection or ask for a web page on a schedule, [notifications](docs/usage.md#settings-and-notifications), and the [`zeovpn` command line tool](docs/usage.md#command-line). "Everything through this VPN" is planned and cannot be switched on.

## Quick Start

This makes the unsigned build. You need Xcode, `devbox` and, on Apple Silicon, Rosetta 2; see [Requirements](docs/installation.md#requirements).

```bash
git clone https://github.com/vtmocanu/zeo-vpn-bar.git
cd zeo-vpn-bar
devbox install
PATH="$PWD/.devbox/nix/profile/default/bin:$PATH" Scripts/build-unsigned-app.sh
open DerivedData/Build/Products/Development/ZeoVPNBar.app
```

The first build also builds the pinned OpenConnect stack (about 10 minutes; cached per user afterwards). It needs `pkg-config`, which `devbox install` provides, and Rosetta 2 on Apple Silicon for the stack's x86_64 self-test.

A shield appears in the menu bar; click it. To see it with content, turn on "Show example VPNs" at the end of its Settings page.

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

Credentials are intentionally absent from this model. Settings of one backend are in an optional `backendExtension`; routes, names and DNS servers that the user left out or added are in an optional `networkPolicyExtension`. What the VPN itself sends is never stored in a profile. Of the profile-persistence, credential-storage, and runtime-coordination stack the app builds at launch, only the helper-side lease coordinator, which runs inside the privileged helper process rather than the app, is not constructed alongside it; see [Architecture](docs/architecture.md). Test targets define fake `EngineAdapter` conformances for their own use; none of them reaches a shipped build.

## Development

SwiftPM builds and tests the reusable modules. The committed Xcode project is the canonical app and helper assembler. The tests link the OpenConnect stack, and one module needs its headers, so `task build` and `task test` build or reuse it first.

```bash
devbox install
export PATH="$PWD/.devbox/nix/profile/default/bin:$PATH"
task build
task test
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
