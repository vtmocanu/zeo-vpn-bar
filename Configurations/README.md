# Signing configurations

Development is unsigned or ad hoc. Its `ZEO_FAKE_HELPER_TRANSPORT` compilation condition is unused: no Swift source reads it. The fake `InProcessTransport` is gated by `#if DEBUG` instead, which SwiftPM's default debug build and the Xcode Development configuration both define for package targets. Default configurations omit the `ZEOVPN_LIVE_XPC` flag for live transport and daemon registration. The explicit `app:build-live` task supplies it to the signed Integration build and verifies package compiler propagation. Local Apple Development registration, trusted helper health, Keychain read/query without provisioning and one AnyConnect connection with teardown were measured on macOS 26.7; see the [local verification record](../docs/live-helper-verification.md) for limits and remaining controls. CI and the forged-removal check compile this path only; they do not exercise a live daemon. Default Release still fails closed without the live flag. Never substitute ad hoc daemon signing or relaxed code requirements.

Integration derives from the hardened Release configuration. It fixes signing, hardened-runtime, entitlement, and compilation-condition safety settings after the optional local override is read. The ignored `LocalSigning.xcconfig` may supply the local Team ID, but it cannot weaken those fixed settings.

The Integration validator matches a valid code-signing identity's SHA-1 to its exported certificate, then requires an Apple Development common name and a subject OU equal to the configured Team ID. The parenthetical in an Apple Development display name identifies the member, so it is not used as the team check. `task check:signing-identity-controls`, included in `check:integration-settings`, tests this distinction with neutral certificates and mocked keychain enumeration.

`verify-signed-artifacts.sh` delegates embedded app/helper requirement validation to the authoritative bundle verifier, which exact-matches both expanded templates and signature Team ID and compiles them with the system Security parser. CI runs hostile controls against a weakened embedded requirement and every forbidden top-level entitlement key through those same verifier paths. The signed scheme does not attach LLDB: build it first, verify the products, then launch the app separately.

Effective entitlement inspection requests XML explicitly and rejects inspection errors or non-plist output. A successful empty result means no entitlement blob; a plist is linted and checked for forbidden keys. The runner requires an absent blob on each architecture, and its inspection errors also fail the build or verification.

See [Signed verification](../docs/signed-verification.md) for what the Apple Development fixture and the live daemon lane each validate and their required evidence fields. Current pass/blocked status lives only in the PRD's ["M8 lane ledger"](../prds/1-secure-application-foundation.md#m8-lane-ledger-2026-09-24); neither this file nor the signed-verification page duplicates it.

When an Apple Development fixture identity is available:

```bash
cp Configurations/LocalSigning.xcconfig.example Configurations/LocalSigning.xcconfig
Scripts/verify-integration-build-settings.sh
devbox install
export PATH="$PWD/.devbox/nix/profile/default/bin:$PATH"
task deps:openconnect
xcodebuild \
  -project ZeoVPNBar.xcodeproj \
  -scheme ZeoVPNBar-SignedIntegration \
  -configuration Integration \
  -destination 'generic/platform=macOS' \
  -derivedDataPath DerivedData \
  build
Scripts/verify-signed-artifacts.sh DerivedData/Build/Products/Integration/ZeoVPNBar.app
open DerivedData/Build/Products/Integration/ZeoVPNBar.app
```

`task deps:openconnect` builds or reuses the OpenConnect stack the runner links; an uncached build needs `pkg-config` from devbox and, on Apple Silicon, Rosetta 2. Replace the example Team ID locally and do not commit the override. These commands validate the signed fixture only. They do not authorize or prove daemon registration.
