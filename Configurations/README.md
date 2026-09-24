# Signing configurations

Development is unsigned or ad hoc. Its `ZEO_FAKE_HELPER_TRANSPORT` compilation condition is unused: no Swift source reads it. The fake `InProcessTransport` is gated by `#if DEBUG` instead, which SwiftPM's default debug build and the Xcode Development configuration both define for package targets. Live transport and daemon registration (`LiveXPCTransport`, `HelperRegistration`) sit behind `ZEOVPN_LIVE_XPC`, which no build configuration defines, so no build configuration compiles that code path, and none can register the daemon. Release defines neither condition, so it fails closed the same way.

Integration derives from the hardened Release configuration. It fixes signing, hardened-runtime, entitlement, and compilation-condition safety settings after the optional local override is read. The ignored `LocalSigning.xcconfig` may supply the local Team ID, but it cannot weaken those fixed settings.

The Apple Development fixture lane validates build-expanded requirement construction, effective signature flags and entitlements, and a future non-daemon XPC fixture. `verify-signed-artifacts.sh` delegates embedded app/helper requirement validation to the authoritative bundle verifier, which exact-matches both expanded templates and signature Team ID and compiles them with the system Security parser. CI runs hostile controls against a weakened embedded requirement and every forbidden top-level entitlement key through those same verifier paths. Apple Development signing is not sufficient to claim live `SMAppService` LaunchDaemon registration. The signed scheme does not attach LLDB. Build it first, verify the products, and launch the app separately.

Preflight on 2026-09-18 found no valid code-signing identity. Availability of a dedicated approval-capable test account is unknown. The live transport and daemon-registration code exist behind `ZEOVPN_LIVE_XPC`; no build configuration defines that condition, so only the manual `swift build -Xswiftc -DZEOVPN_LIVE_XPC` type-check gate compiles it, and it has never run against a live daemon. Live daemon registration also requires an appropriately signed and notarized app plus administrator approval. The live lane therefore remains blocked and must not be weakened with ad hoc signing or relaxed code requirements.

When an Apple Development fixture identity is available:

```bash
cp Configurations/LocalSigning.xcconfig.example Configurations/LocalSigning.xcconfig
Scripts/verify-integration-build-settings.sh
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

Replace the example Team ID locally and do not commit the override. These commands validate the signed fixture only. They do not authorize or prove daemon registration.
