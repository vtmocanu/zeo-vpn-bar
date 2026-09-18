# Signing configurations

Development and Release builds are unsigned and compile only the fake-helper seam. They never register or connect to the launch daemon.

Integration derives from the hardened Release configuration and is reserved for the mandatory signed local lane. It requires an Apple Development identity, a ten-character Team ID in the ignored `LocalSigning.xcconfig`, and a dedicated macOS test account that can approve the bundled daemon.

Preflight on 2026-09-18 found no valid code-signing identity. Availability of the dedicated approval-capable test account is unknown. The Integration lane is therefore blocked and must not be weakened with ad hoc signing or relaxed code requirements.

When both prerequisites exist:

```bash
cp Configurations/LocalSigning.xcconfig.example Configurations/LocalSigning.xcconfig
```

Replace the example Team ID locally, then use the `ZeoVPNBar-SignedIntegration` scheme. Do not commit the local override.
