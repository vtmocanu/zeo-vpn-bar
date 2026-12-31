# Signed Verification

This page is the signed local checklist: what the Apple Development fixture and the live daemon lane each validate, the evidence to record for a run, and the Manual UX checklist a human runs against a build. It does not repeat [Configurations/README.md](../Configurations/README.md)'s build mechanics or [CONTRIBUTING.md](../CONTRIBUTING.md)'s CI checklist. Current pass/blocked status for every control is tracked once, in the PRD's ["M8 lane ledger"](../prds/1-secure-application-foundation.md#m8-lane-ledger-2026-09-24); this page does not copy it.

## Apple Development fixture

This mandatory maintainer fixture validates signed build mechanics without claiming `SMAppService` LaunchDaemon registration. It must run without LLDB attachment; the `ZeoVPNBar-SignedIntegration` scheme does not attach one. For each run, record the test date, macOS version, app/helper build identity, code-signing identity class, effective flags and entitlements, and a sanitized result artifact.

1. Confirm the Integration build omits `get-task-allow` and every other debug trust weakening. Integration intentionally changes the earlier empty-app-entitlement contract: only its app target now embeds a Mac Development profile and the exact three private-app Keychain identity entitlements described in [Signing configurations](../Configurations/README.md). The helper remains empty, the runner has no entitlement blob, and Development/Release are unchanged. The default Integration fixture still does not enable live XPC.
2. Compile both build-expanded requirement strings with the public Security parser.
3. Exercise a non-daemon bilateral XPC fixture: a wrong app ID or signer never reaches the listener delegate, and a wrong service ID or signer invalidates the client connection before trusted traffic. Not runnable: no non-daemon XPC fixture exists yet.
4. Real Keychain remember, locked access, update, forget, profile-deletion, and retry behavior, plus two independently stopped or deleted fake profile lifecycles, moved to the distribution PRD's signed fixture app; they are not part of this fixture.

Build and run it with the commands in [Configurations/README.md](../Configurations/README.md).

## Live daemon lane

The [explicit local lane](live-helper-verification.md) measured daemon registration/launch, bilateral trusted negotiation/health, the Data Protection Keychain read/query path without provisioning, and one AnyConnect client-certificate tunnel followed by interface/runner teardown on 2026-10-07. The Apple Development signed, non-quarantined app ran on macOS 26.7 after administrator approval; notarization was not enforced locally. On 2026-10-15, concurrent GlobalProtect and AnyConnect client-certificate tunnels from the app, first-profile teardown with the second runner unchanged, and final runner/interface cleanup passed at `947be7c`. Remember/save failed in that earlier run; diagnostic build `5823319` exposed status `-34018` (`errSecMissingEntitlement`) in the persistence path. The later provisioned app at `7782a13`, run `live-20261015-06`, passed frozen build, separate reverification and installed-copy/signature checks. The user reported successful Remember, reconnect without a VPN login-password prompt after app relaunch, and Forget followed by the expected login prompt after another relaunch, for one GlobalProtect login credential. This is user-reported UI lifecycle acceptance, not an independently queried Keychain item or OSStatus. See the canonical [2026-10-15 provisioned credential evidence](live-helper-verification.md#provisioned-login-credential-lifecycle-2026-10-15) for the combined branch/worktree, source gate, profile expiry and exact limits. Certificate-passphrase saving, locked access, saved-value replacement/update, failure injection/retry recovery, negative/dedicated-account controls, other OS versions and distribution acceptance remain unverified live. These findings do not establish notarized distribution or Gatekeeper acceptance. Milestones M4, M5, and M9 remain incomplete until their required controls pass. Record the test date, macOS version, app/helper build and signing identity class, approval state, and a sanitized result artifact.

1. Register, approve, deny, query, replace, and unregister the launch daemon.
2. Verify both public requirement setters against the registered daemon.
3. Inspect process arguments, environment, journal, and log output for sentinels.
4. Move or replace the app and verify stale registration and version-skew recovery.
5. Exercise unregister with no leases, active leases, stale leases, and cleanup failure.

Update 2026-10-07: the host now has one valid Apple Development signing identity. Default configurations omit `ZEOVPN_LIVE_XPC`; the explicit local task supplies global compiler flags and checks their propagation. The measured subset above does not close the full acceptance matrix. The earlier zero-identity measurement describes the earlier host state.

## Manual UX

A human runs this checklist against a build; it covers the PRD's "Validation strategy / Manual UX" bullets. Row 1 and the lease half of row 4 run on unsigned Development. Row 5 needs Release. The explicit signed local app enables the helper states and Connect path for rows 2 and 3; its remaining negative and locked-Keychain scenarios have not been measured. Credential-cleanup failure in row 4 remains automated coverage, because a planted retryable failure can be cleared by launch-time cleanup before it is observed.

| # | PRD bullet | Lane |
|---|---|---|
| 1 | Profile validation displays a field-specific error without losing edits | Unsigned Development |
| 2 | Denied, missing, disabled, or incompatible helper leaves profile editing available and privileged controls disabled with one actionable status | Explicit signed local app; remaining negative states not measured |
| 3 | Locked Keychain waits without prompting for replacement | Explicit signed local app; locked-Keychain behavior not measured |
| 4 | Failed credential or lease cleanup remains visible and retryable after restart | Lease half: unsigned Development with a planted store. Credential half: not runnable, automated-only |
| 5 | Production foundation build contains no active fake Connect action | Release build only |

### 1. Field-specific validation displays without losing edits

Lane: unsigned Development. The duplicate-endpoint check only runs once every row is individually valid, so exercise it separately from the per-field errors.

Open "Open Zeo VPN Bar…", then New Profile, or AnyConnect compatible in step 2 of the setup page while there are no profiles (it starts on the General tab with Name empty and one server row, host empty and port `443`). Leave Name empty, set the endpoint's Host to `https://vpn.example.com`, and set its Port to `0`; Save.

Expected: the sheet stays open, the typed values are kept, and each field shows its own error: "Enter a name of 1 to 80 characters (at most 256 bytes) without control characters or line breaks.", "Enter a hostname or an IP address, without a scheme, port, or path.", "Enter a port from 1 to 65535."

Fix Name to a valid value and the endpoint to Host `vpn.example.com`, Port `443`. Click Add backup server (the new row again defaults to host empty, port `443`), then set its Host to `vpn.example.com` and Port to `443` too, matching the first row exactly; Save.

Expected: the sheet stays open, and the second row shows "This endpoint repeats an earlier one."

Remove both endpoints and Save: "Add between 1 and 16 endpoints." Add one endpoint back, set it to `vpn.example.com`:`443`, and Save: the sheet closes, and the profile appears in the sidebar and the popover.

### 2. Denied, missing, disabled, or incompatible helper leaves editing available, privileged controls disabled

Lane: unsigned Development shows the "not included" state only. The explicit signed local app supplies the live helper path; the remaining negative states and their actions need separate measurements.

Expected: the popover shows "Helper: not included in this build"; step 1 of the setup page, while there are no profiles, reads "The privileged helper is not part of this build. Profile editing is available; connecting is not."; with a profile, Helper in the sidebar opens a page titled "Not included in this build"; no helper action button appears; New Profile and Edit still work, and without profiles step 2 of the setup page still opens the editor. Automated coverage for the four named states: `Tests/ZeoVPNBarUITests` helper-status and action-table tests.

### 3. Locked Keychain waits without prompting for replacement

The explicit signed local app can start a live attempt, but locked-Keychain behavior has not been measured. Automated coverage remains in `Tests/ZeoVPNBarUITests/Acceptance/CredentialJourneyAcceptanceTests`: a locked Keychain waits without secret fields, retries an unlock hint, keeps waiting if still locked, and never replaces a saved value merely because it is locked. A successful unlocked read/query does not establish these locked-access behaviors.

### 4. Failed cleanup remains visible and retryable after restart

Lane: the lease half runs on unsigned Development with a planted store. The credential half cannot be demonstrated manually, for a different reason than row 3: deletion's credential sweep calls `CredentialStore.purge` (`ProfileCleanupDriver.swift:44`), which succeeds as soon as there is nothing saved to delete, so it never fails on its own; and even a manually planted failed step is retryable, so the launch-time `resumeCleanup` (`AppModel.swift:182`) retries and clears it before a human can observe the failure, let alone press Retry. Automated-only.

Create a profile and quit the app. In `~/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar/ProfileStore/`, read the new profile's ID from `profiles.json`, generate a fresh lowercase UUID (`uuidgen | tr 'A-F' 'a-f'`; the manifest parser accepts only the canonical lowercase form, and `uuidgen` emits uppercase), then replace `cleanup-manifest.json` with:

```json
{"schemaVersion":2,"entries":[],"leaseIntents":[{"profileID":"<the profile's id>","operationID":"<the lowercase UUID>"}]}
```

Relaunch. Expected: the profile's detail view shows a lease-cleanup section with a "Retry Cleanup" button; pressing it leaves the section in place, because the unsigned build's transport fails as unavailable and the action stays retryable. Delete the profile: a "Pending deletion" row appears in the sidebar and survives quit and relaunch, with its own Retry Cleanup action.

### 5. Production foundation build contains no active fake Connect action

Lane: Release build only; the Development build embeds the fake in-process transport (`InProcessTransport`, gated by `#if DEBUG`), so this row cannot run there. `FakeEngineAdapter` and `InMemoryCredentialBackend` are not a useful control here: neither ever reaches any app build, Development included, so their absence alone does not distinguish Release. No script builds Release; build it directly:

```bash
xcodebuild \
  -project ZeoVPNBar.xcodeproj \
  -scheme ZeoVPNBar \
  -configuration Release \
  -destination 'generic/platform=macOS' \
  -derivedDataPath DerivedData \
  build
Scripts/verify-app-bundle.sh DerivedData/Build/Products/Release/ZeoVPNBar.app
```

Then check each architecture slice on its own, with `SystemKeychainBackend` as the positive control that proves the scan is reading the slice it claims to:

```bash
app="DerivedData/Build/Products/Release/ZeoVPNBar.app/Contents/MacOS/ZeoVPNBar"
for arch in arm64 x86_64; do
  slice="$(mktemp)"
  lipo -thin "$arch" "$app" -output "$slice"
  strings -a "$slice" | grep -qF SystemKeychainBackend || echo "$arch: missing positive control"
  strings -a "$slice" | grep -qF InProcessTransport && echo "$arch: InProcessTransport present (should be absent)"
  rm -f "$slice"
done
```

Expected: OpenConnect profiles show their disconnected state with no Connect
action; their details explain incomplete settings or the unavailable helper.
OpenVPN profiles show the engine-not-installed state in every build without
the OpenVPN engine. `verify-app-bundle.sh`
passes, and the slice loop prints nothing: `SystemKeychainBackend` is present
and `InProcessTransport` absent from both architecture slices. The installed
OpenConnect adapter does not turn a Development or Release build into a live
helper lane.
