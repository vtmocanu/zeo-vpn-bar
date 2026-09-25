# Contributing

Thank you for contributing to Zeo VPN Bar.

## Development setup

See [Installation](docs/installation.md) for requirements, the tested toolchain, and the private-clone note.

Clone the repository and run the reusable-module checks:

```bash
git clone https://github.com/vtmocanu/zeo-vpn-bar.git
cd zeo-vpn-bar
swift build
swift test
```

The committed Xcode project, not a SwiftPM executable, assembles the application and helper products; the full build and verification sequence is the quality gate below.

## Changes

1. Create a focused branch.
2. Keep credentials, private endpoints, internal routes, and personal information out of every commit.
3. Add or update tests for behavior changes.
4. Run the complete quality gate below.
5. Open a pull request that explains the problem and the chosen solution.

Prefer small changes with clear ownership boundaries. VPN engines, privileged operations, credential storage, profile state, and presentation should remain independently testable.

## Quality gate

Run these commands from the repository root after staging the intended files. "CI job" names the `.github/workflows/test.yml` job and step that runs the same check; "Local only" means no CI job runs it yet.

| Command | CI job (step) | PRD requirement or ledger row |
|---|---|---|
| `swift build` | `swiftpm` ("Build modules") | Required in CI: SwiftPM build and unit tests |
| `swift test` | `swiftpm` ("Run unit tests") | Required in CI: SwiftPM build and unit tests; profile endpoint, schema, migration, corrupt-store recovery, cleanup-manifest, and future-version fixtures; Keychain query and state-machine tests through a fake store; XPC envelope, size, field validation, and wire and protocol versioning; helper lease ID, CSPRNG failure, domain-separated verifier, constant-time comparison, traversal, cross-profile isolation, lost-capability recovery, and unregister tests in a non-root harness; runtime concurrency, stale-event, credential transaction, and independent cleanup tests; secret sentinel scan over serialized state, logs, errors, and diagnostic descriptions. Also every "M8 lane ledger" secret-sentinel row (copyable adapters; profile files and diagnostic export; journals; logs and process arguments, via a repository-wide static API scan; errors and envelopes) |
| `Scripts/check-public-content.sh` | `swiftpm` ("Check public content") | M9 eventual-public hygiene criterion (not a "Required in CI" bullet) |
| `Scripts/check-noncopyable-secrets.sh` | `move-only-secrets` | "M8 lane ledger": move-only wrappers carry a constant `redactedSummary` and no diagnostic conformance |
| `Scripts/check-forged-removal-evidence.sh` | `forged-removal-evidence` | "M8 lane ledger": cleanup and gated unregister orchestration (the must-not-compile check for forged unregister evidence) |
| `swift build --build-tests -Xswiftc -DZEOVPN_LIVE_XPC` | `live-xpc-build` | "M8 lane ledger": the live daemon lane row. This job compiles the live lane as a type check only; it never runs it |
| `swift test --sanitize=thread` (about 2 minutes) | `thread-sanitizer` | Required in CI: runtime concurrency, stale-event, credential transaction, and independent cleanup tests, confirmed race-free. A red run with a ThreadSanitizer report is a real race; a red run without one is the known 5-second wait-budget flake |
| `Scripts/verify-integration-build-settings.sh` | `xcode-bundle` ("Verify Integration build settings") | Required Apple Development fixture: confirm the Integration build omits `get-task-allow` and every other debug trust weakening, checked structurally without needing a signing identity; also guards that Release never enables `ZEO_SIGNED_INTEGRATION` or `ZEO_FAKE_HELPER_TRANSPORT`, and that the signed scheme carries no LLDB launcher |
| `Scripts/test-signed-artifact-verifier.sh` | `xcode-bundle` ("Test signed verifier entitlement controls") | Hostile control for the forbidden-entitlement check the Apple Development fixture's effective-entitlements verification uses |
| `Scripts/build-unsigned-app.sh` | `xcode-bundle` ("Build unsigned universal app") | Required in CI: Xcode app and helper build for the declared architectures |
| `Scripts/test-bundle-verifier.sh DerivedData/Build/Products/Development/ZeoVPNBar.app` | `xcode-bundle` ("Test bundle requirement controls") | Required in CI: negative ad-hoc requirement evidence, a hostile control for the row below, plus daemon-plist and fake/double-absence hostile controls |
| `Scripts/verify-app-bundle.sh DerivedData/Build/Products/Development/ZeoVPNBar.app` | `xcode-bundle` ("Verify app bundle") | Required in CI: bundle-layout and property-list inspection without daemon registration; requirement-string grammar, exact identifier/Team substitution, and forbidden-entitlement clauses; on this unsigned invocation, also confirms an ad hoc signature with no Team ID |
| `gitleaks git --staged --no-banner --redact` | Local only | Required in CI: repository secret scan (staged diff only; scans 0 commits on a clean tree) |
| `gitleaks git --no-banner --redact --log-opts='--all -m' .` | `gitleaks` ("Scan full history for secrets") | Required in CI: repository secret scan (full history, on push to `main` and on pull request) |
| `Scripts/check-private-content.sh` | Local only | M9 eventual-public hygiene criterion: private organization names and hosts (not a "Required in CI" bullet; CI has no pattern file) |
| `Scripts/test-private-content-check.sh` | Local only | Self-test for `check-private-content.sh`'s own planted-literal control |

Install `gitleaks` locally to run the secret-scan rows (for example `brew install gitleaks`); the evidence behind this table was produced with 8.30.1, and the CI job pins the same version by a hard-coded sha256. `gitleaks` does not read commit messages or author/committer identities; `Scripts/check-private-content.sh` covers those, plus file contents and paths, against a pattern file of literal, case-insensitive organization names and hosts kept outside the repository at `${ZEOVPN_PRIVATE_PATTERNS:-$HOME/.config/zeo-vpn-bar/private-patterns.txt}` (one literal per line; `#`-prefixed and blank lines are skipped). It fails closed if that file is missing, empty, unreadable, or stored inside the repository, and it never prints a matched literal, only the pattern's index and the finding's location.

The current M8 pass/blocked status for every control above lives in the PRD's ["M8 lane ledger"](prds/1-secure-application-foundation.md#m8-lane-ledger-2026-09-24); this file does not duplicate it.

The Apple Development fixture and live daemon lanes are separate maintainer gates. The fixture lane does not prove daemon registration. Live `SMAppService` LaunchDaemon acceptance requires a build that defines `ZEOVPN_LIVE_XPC` for the package targets, an appropriately signed and notarized app, administrator approval, and a dedicated test account. Never substitute ad hoc signing or weakened peer requirements. See [Signed verification](docs/signed-verification.md) and [Configurations/README.md](Configurations/README.md).

## Security

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md) instead.

## Conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
