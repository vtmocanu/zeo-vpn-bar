# Signing configurations

Development is unsigned or ad hoc. Its `ZEO_FAKE_HELPER_TRANSPORT` compilation condition is unused: no Swift source reads it. The fake `InProcessTransport` is gated by `#if DEBUG` instead, which SwiftPM's default debug build and the Xcode Development configuration both define for package targets. Default configurations omit the `ZEOVPN_LIVE_XPC` flag for live transport and daemon registration. The explicit `app:build-live` task supplies it to the signed Integration build and verifies package compiler propagation. Local Apple Development registration, trusted helper health, Keychain read/query without provisioning and one AnyConnect connection with teardown were measured on macOS 26.7; see the [local verification record](../docs/live-helper-verification.md) for limits and remaining controls. CI and the forged-removal check compile this path only; they do not exercise a live daemon. Default Release still fails closed without the live flag. Never substitute ad hoc daemon signing or relaxed code requirements.

Every build has routes and names (PRD #4). The receipt of an `app:build-live` run binds the compiler log's digest. A run from before this change has a build mode in its receipt: verify it with the scripts of its own commit.

Integration derives from the hardened Release configuration. It fixes signing, hardened-runtime, entitlement, and compilation-condition safety settings after the optional local override is read. The ignored `LocalSigning.xcconfig` supplies exactly a local Team ID, the UUID-valued `ZEO_APP_PROVISIONING_PROFILE` and, optionally, `ZEO_APP_BUNDLE_IDENTIFIER`. The UUID identifies the expected cached profile to validate, freeze and compare with the embedded bytes; it does not direct Xcode's automatic profile choice. Only the app Integration target uses Automatic signing, with both explicit and legacy provisioning selectors empty. The helper and runner retain Manual Integration settings with no profile. Production builds do not pass provisioning-update or device-registration flags, never silently revise the expected UUID, and fail closed if Xcode embeds different profile bytes. `ZEO_APP_BUNDLE_IDENTIFIER` names the app for a builder with another Apple account ([guide](../docs/build-it-yourself.md)); without it the project's own `io.github.vtmocanu.zeo-vpn-bar` applies. It sets the app's bundle identifier and the one identifier in the helper's requirement on the app. The build checks demand the same name in the app's Info.plist and in each architecture's signature, entitlements and embedded helper requirement, and in the profile. Names below the project's own are refused. Development and Release cannot change it, and the signed-artifact verifier without a signing file accepts only the project's own name. The helper, runner and command-line tool identifiers are fixed. No includes, arbitrary settings, duplicate assignments or symlinked signing paths are allowed. Both the app and helper run their own signing validation phase. Development and Release retain their empty app entitlement source and do not select a profile.

The Integration validator matches a valid code-signing identity's SHA-1 to its exported certificate, then requires an Apple Development common name and a subject OU equal to the configured Team ID. The parenthetical in an Apple Development display name identifies the member, so it is not used as the team check. `task check:signing-identity-controls`, included in `check:integration-settings`, tests this distinction with neutral certificates and mocked keychain enumeration.

`verify-signed-artifacts.sh` delegates embedded app/helper requirement validation to the authoritative bundle verifier, which exact-matches both expanded templates and signature Team ID and compiles them with the system Security parser. CI runs hostile controls against a weakened embedded requirement and every forbidden top-level entitlement key through those same verifier paths. The signed scheme does not attach LLDB: build it first, verify the products, then launch the app separately.

Integration now requires an app-only Mac Development provisioning profile for Data Protection Keychain access. Obtain it through Xcode's supported account/signing flow for the exact app identifier (`io.github.vtmocanu.zeo-vpn-bar`, or the configured one), the local team, current Mac and Apple Development certificate. Provisioning acquisition is a separate, explicit step, never part of a build task: `task app:renew-profile` (`Scripts/renew-app-profile.sh`) builds a throwaway copy of HEAD with `-allowProvisioningUpdates` only so that Xcode, using the account it is signed in to, fetches or creates the profile. It then selects the newest cached profile that passes the signing validator's applicability checks and prints its UUID and expiry. It changes the local UUID only with `UPDATE=1`, and it never registers a device. The expected UUID must resolve to `~/Library/Developer/Xcode/UserData/Provisioning Profiles/<UUID>.provisionprofile`; older cache locations and profile-name selectors are not supported. Keep the profile and all its metadata out of Git.

The app's Integration entitlement source has exactly three keys: `com.apple.application-identifier`, `com.apple.developer.team-identifier`, and a single `keychain-access-groups` entry equal to its private app identifier. `AppIdentifierPrefix` comes from the profile, not an assumed Team ID. Base-entitlement injection remains disabled. Effective entitlement inspection requests XML on both architectures and rejects absent, unresolved, wrong or extra app entitlements, including debug keys even when false. The helper remains empty and the runner requires an absent blob. Bilateral requirements and hardened signing remain unchanged.

Checks inspect CMS signature integrity, matching Apple-tool decoded content, system certificate trust and the provisioning-signing purpose OID. They require a current macOS profile for the exact app/team/current Mac, a profile-authorized actual app signing leaf on each architecture and the private Keychain group. These are build-time inspection checks, not a replacement for macOS provisioning enforcement or a successful Keychain save. They do not establish online revocation status. `task check:signed-verifier-controls` includes offline profile, entitlement and frozen-profile drift controls; structural settings checks need neither an account nor a real profile.

Profiles expire independently of signing certificates. The disposable local probe's profile lifetime was seven days. Check the actual profile's expiry, renew it before it expires (`task app:renew-profile UPDATE=1`, or Xcode's account flow), and build a fresh reviewed run. Reverification rejects expired or not-yet-valid profiles even when the frozen bytes are unchanged. Never repair an expired frozen run in place, enable debug entitlements or downgrade the Keychain backend.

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
