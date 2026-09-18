# Contributing

Thank you for contributing to Zeo VPN Bar.

## Development setup

Requirements:

- macOS 14 or newer
- Xcode with Swift 6 or newer

Clone the repository and run the reusable-module checks:

```bash
git clone https://github.com/vtmocanu/zeo-vpn-bar.git
cd zeo-vpn-bar
swift build
swift test
```

The committed Xcode project, not a SwiftPM executable, assembles the application and helper products. Build and inspect the unsigned universal bundle with:

```bash
Scripts/build-unsigned-app.sh
Scripts/test-bundle-verifier.sh DerivedData/Build/Products/Development/ZeoVPNBar.app
Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app
```

## Changes

1. Create a focused branch.
2. Keep credentials, private endpoints, internal routes, and personal information out of every commit.
3. Add or update tests for behavior changes.
4. Run the complete quality gate below.
5. Open a pull request that explains the problem and the chosen solution.

Prefer small changes with clear ownership boundaries. VPN engines, privileged operations, credential storage, profile state, and presentation should remain independently testable.

## Quality gate

Run these commands from the repository root after staging the intended files:

```bash
swift build
swift test
Scripts/build-unsigned-app.sh
Scripts/test-bundle-verifier.sh DerivedData/Build/Products/Development/ZeoVPNBar.app
Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app
Scripts/verify-integration-build-settings.sh
Scripts/test-signed-artifact-verifier.sh
Scripts/check-public-content.sh
gitleaks git --staged --no-banner --redact
```

The Apple Development fixture and live daemon lanes are separate maintainer gates. The fixture lane does not prove daemon registration. Live `SMAppService` LaunchDaemon acceptance requires implemented helper transport, an appropriately signed and notarized app, administrator approval, and a dedicated test account. Never substitute ad hoc signing or weakened peer requirements. See [Configurations/README.md](Configurations/README.md).

## Security

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md) instead.

## Conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
