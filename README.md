# Zeo VPN Bar

A native macOS menu bar app for managing multiple concurrent OpenConnect and OpenVPN connections.

[![test](https://github.com/vtmocanu/zeo-vpn-bar/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/vtmocanu/zeo-vpn-bar/actions/workflows/test.yml)
[![release](https://img.shields.io/github/v/release/vtmocanu/zeo-vpn-bar)](https://github.com/vtmocanu/zeo-vpn-bar/releases)
[![license](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

<!-- Hero screenshot pending: docs/img/zeo-vpn-bar-menu.png should show multiple VPN profiles and their connection states. -->

## Quick Start

Zeo VPN Bar currently provides an initial application and domain-model scaffold.

```bash
git clone https://github.com/vtmocanu/zeo-vpn-bar.git
cd zeo-vpn-bar
swift run ZeoVPNBar
```

The menu bar shows the application name, version, and a Quit action. VPN process management is not implemented in version 0.0.1.

## Example

The core model distinguishes OpenConnect protocols from the separate OpenVPN backend:

```swift
let profile = VPNProfile(
    name: "Example",
    host: "vpn.example.com",
    port: 443,
    backend: .openConnect(.globalProtect),
    routes: ["10.20.0.0/16"]
)
```

## Documentation

- [Installation](docs/installation.md)
- [Configuration](docs/configuration.md)
- [Architecture](docs/architecture.md)
- [Credential storage](docs/credentials.md)
- [Usage](docs/usage.md)
- [Troubleshooting](docs/troubleshooting.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md).

## License

Zeo VPN Bar is available under the [MIT License](LICENSE).
