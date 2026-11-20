# Signing configurations

Development is unsigned or ad hoc. Its `ZEO_FAKE_HELPER_TRANSPORT` compilation condition is unused: no Swift source reads it. The fake `InProcessTransport` is gated by `#if DEBUG` instead, which SwiftPM's default debug build and the Xcode Development configuration both define for package targets. Default configurations omit the `ZEOVPN_LIVE_XPC` flag for live transport and daemon registration. The explicit `app:build-live` task supplies it to the signed Integration build and verifies package compiler propagation. Local Apple Development registration, trusted helper health, Keychain read/query without provisioning and one AnyConnect connection with teardown were measured on macOS 26.7; see the [local verification record](../docs/live-helper-verification.md) for limits and remaining controls. CI and the forged-removal check compile this path only; they do not exercise a live daemon. Default Release still fails closed without the live flag. Never substitute ad hoc daemon signing or relaxed code requirements.

PRD #4's route-only slice has a single signed opt-in: `ZEOVPN_ROUTE_SLICE=1 task app:build-live`. It adds `-DZEOVPN_ROUTE_SLICE` to that run only and records the mode in the run's `build-mode` file. The receipt binds the mode and the compiler log's digest, so `app:verify-live` reverifies in the recorded mode and refuses a different requested one. In route-slice mode the live verifier requires the define in every module that contains slice code (`HelperClient`, `ZeoVPNBarUI`, `ZeoVPNHelperCore`, `VPNRuntime`, `OpenConnectEngine`, `PrivilegedIPC`) on both architectures, and requires the `ZEOVPN-ROUTE-SLICE-BUILD-v1` marker in the app and helper slices. A normal run must have neither the define in any compiler invocation nor the marker. Development, plain Integration and Release builds never carry the slice. The bundle verifier's default mode, used by every caller except a route-slice live run, rejects the marker; its explicit `--route-slice` mode, passed only by the live verifier for a run recorded in that mode, requires it. Every existing signing, entitlement and trust check is unchanged in both modes.

Integration derives from the hardened Release configuration. It fixes signing, hardened-runtime, entitlement, and compilation-condition safety settings after the optional local override is read. The ignored `LocalSigning.xcconfig` supplies exactly a local Team ID and the UUID-valued `ZEO_APP_PROVISIONING_PROFILE`. The UUID identifies the expected cached profile to validate, freeze and compare with the embedded bytes; it does not direct Xcode's automatic profile choice. Only the app Integration target uses Automatic signing, with both explicit and legacy provisioning selectors empty. The helper and runner retain Manual Integration settings with no profile. Production builds do not pass provisioning-update or device-registration flags, never silently revise the expected UUID, and fail closed if Xcode embeds different profile bytes. No includes, arbitrary settings, duplicate assignments or symlinked signing paths are allowed. Both the app and helper run their own signing validation phase. Development and Release retain their empty app entitlement source and do not select a profile.

The Integration validator matches a valid code-signing identity's SHA-1 to its exported certificate, then requires an Apple Development common name and a subject OU equal to the configured Team ID. The parenthetical in an Apple Development display name identifies the member, so it is not used as the team check. `task check:signing-identity-controls`, included in `check:integration-settings`, tests this distinction with neutral certificates and mocked keychain enumeration.

`verify-signed-artifacts.sh` delegates embedded app/helper requirement validation to the authoritative bundle verifier, which exact-matches both expanded templates and signature Team ID and compiles them with the system Security parser. CI runs hostile controls against a weakened embedded requirement and every forbidden top-level entitlement key through those same verifier paths. The signed scheme does not attach LLDB: build it first, verify the products, then launch the app separately.

Integration now requires an app-only Mac Development provisioning profile for Data Protection Keychain access. Obtain it through Xcode's supported account/signing flow for the exact app identifier `io.github.vtmocanu.zeo-vpn-bar`, the local team, current Mac and Apple Development certificate. Provisioning acquisition is manual, not part of a build task. The expected UUID must resolve to `~/Library/Developer/Xcode/UserData/Provisioning Profiles/<UUID>.provisionprofile`; older cache locations and profile-name selectors are not supported. Keep the profile and all its metadata out of Git.

The app's Integration entitlement source has exactly three keys: `com.apple.application-identifier`, `com.apple.developer.team-identifier`, and a single `keychain-access-groups` entry equal to its private app identifier. `AppIdentifierPrefix` comes from the profile, not an assumed Team ID. Base-entitlement injection remains disabled. Effective entitlement inspection requests XML on both architectures and rejects absent, unresolved, wrong or extra app entitlements, including debug keys even when false. The helper remains empty and the runner requires an absent blob. Bilateral requirements and hardened signing remain unchanged.

Checks inspect CMS signature integrity, matching Apple-tool decoded content, system certificate trust and the provisioning-signing purpose OID. They require a current macOS profile for the exact app/team/current Mac, a profile-authorized actual app signing leaf on each architecture and the private Keychain group. These are build-time inspection checks, not a replacement for macOS provisioning enforcement or a successful Keychain save. They do not establish online revocation status. `task check:signed-verifier-controls` includes offline profile, entitlement and frozen-profile drift controls; structural settings checks need neither an account nor a real profile.

Profiles expire independently of signing certificates. The disposable local probe's profile lifetime was seven days. Check the actual profile's expiry, renew through Xcode before it expires, update the local UUID, and build a fresh reviewed run. Reverification rejects expired or not-yet-valid profiles even when the frozen bytes are unchanged. Never repair an expired frozen run in place, enable debug entitlements or downgrade the Keychain backend.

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

`task deps:openconnect` builds or reuses the OpenConnect stack the runner links; an uncached build needs `pkg-config` from devbox and, on Apple Silicon, Rosetta 2. Replace the example Team ID and profile UUID locally before building; do not commit the override or profile. These commands validate the signed fixture only. They do not authorize or prove daemon registration.
