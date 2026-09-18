# Contributing

Thank you for contributing to Zeo VPN Bar.

## Development setup

Requirements:

- macOS 14 or newer
- Swift 6 or newer

Clone the repository and run the checks:

```bash
git clone https://github.com/vtmocanu/zeo-vpn-bar.git
cd zeo-vpn-bar
swift build
swift test
```

## Changes

1. Create a focused branch.
2. Keep credentials, private endpoints, internal routes, and personal information out of every commit.
3. Add or update tests for behavior changes.
4. Run `swift build` and `swift test`.
5. Open a pull request that explains the problem and the chosen solution.

Prefer small changes with clear ownership boundaries. VPN engines, privileged operations, credential storage, profile state, and presentation should remain independently testable.

## Security

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md) instead.

## Conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
