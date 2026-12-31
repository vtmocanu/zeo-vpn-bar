# Contributing

Thank you for contributing to Zeo VPN Bar.

## Development setup

See [Installation](docs/installation.md) for requirements and the tested toolchain.

Clone the repository, install the pinned tools, and run the reusable-module checks. The unit tests link the OpenConnect stack, which `task deps:openconnect` builds from the sources pinned in [ThirdParty/openconnect-stack.pins](ThirdParty/openconnect-stack.pins) (about 10 minutes the first time) and caches per user under `~/Library/Caches/zeo-vpn-bar/openconnect/`; `task test` runs it first (through `test:engine-driver`, which also builds the test-only auth runner), and a cached run takes about a second:

```bash
git clone https://github.com/vtmocanu/zeo-vpn-bar.git
cd zeo-vpn-bar
devbox install
export PATH="$PWD/.devbox/nix/profile/default/bin:$PATH"
task build
task test
```

The `PATH` holds only for this Terminal window; set it again in a new one. If you call Swift yourself, use [Scripts/native-swift/swift](Scripts/native-swift/swift) in place of `swift`, as the tasks do: the default build system of Xcode 27 does not link these tests yet ([#7](https://github.com/vtmocanu/zeo-vpn-bar/issues/7)).

The x86_64 half of the stack build runs a self-test under Rosetta 2. The stack build is `Scripts/build-openconnect.sh`; [ThirdParty/LICENSES.md](ThirdParty/LICENSES.md) lists every component it links, with its licence.

The committed Xcode project, not a SwiftPM executable, assembles the application and helper products; the full build and verification sequence is the quality gate below.

[Taskfile.yml](Taskfile.yml) is the single source of truth for every gate recipe; this file and `.claude/agent-team.md` name its targets rather than restating command lines. [devbox.json](devbox.json) pins `go-task` and `gitleaks` at the versions the gate and CI expect, and `pkg-config` for the stack build (`devbox install`); Xcode and Swift stay system tools. `grype`, used only by the CI-only `scan:deps`, is pinned in its workflow, not in devbox.json.

## Changes

1. Create a focused branch.
2. Keep credentials, private endpoints, internal routes, and personal information out of every commit.
3. Add or update tests for behavior changes.
4. Run the complete quality gate below.
5. Open a pull request that explains the problem and the chosen solution.

**Open an issue first** if your change touches the privileged helper, the runner it starts, or the code and signing files they depend on: every path under `Sources/`, `App/`, `Configurations/` and `Resources/` that [CODEOWNERS](.github/CODEOWNERS) names on its own line. The helper runs as root, so the approach is agreed before anyone writes code. A pull request without an agreed issue may be closed. A vulnerability never goes into an issue; see [Security](#security).

Prefer small changes with clear ownership boundaries. VPN engines, privileged operations, credential storage, profile state, and presentation should remain independently testable.

## Quality gate

The workflow `test` runs on a push to `main`, when a pull request is opened, reopened or gets new commits, and on a manual `workflow_dispatch`. GitHub starts no run for a pull request with a merge conflict, or when the newest commit message asks to skip CI. Every run for an outside contributor's pull request waits for the maintainer's approval. On `main`, the long macOS jobs are skipped when the maintainer's pull request run has already tested exactly the same files; the run then names the one it relies on (`Scripts/find-tested-run.sh`). Run the same checks locally with `task gate`.

The hosted jobs run on GitHub's `xcode-27` image with the Xcode version that `DEVELOPER_DIR` in the workflow names. The job `gate` passes only when every job that has to run passed: a pull request leaves out `openconnect-stack`, a merge of tested files the five long macOS jobs, and the search for that earlier run (`already-tested`) does not count. Two checks keep hosted and local runs equal: `check:ci-covers-gate` fails when a step of `task gate` runs in no job, and `Scripts/run-checked-tests.py` fails a test job when a test is skipped that [Tests/allowed-skips.txt](Tests/allowed-skips.txt) does not list, or when a run has no tests.

Do not run the gate under `devbox run` or `devbox shell`: on macOS that exports a Nix toolchain that breaks `xcodebuild` and `swift` ("tool ... not found"). Put the pinned tools on `PATH` instead:

```bash
devbox install
export PATH="$PWD/.devbox/nix/profile/default/bin:$PATH"
task gate
```

`task gate` runs every check below, in the order listed, and is fail-fast: a red run names one failure, and later targets have not run. Fix it and rerun, or run one target on its own (`task <target>`); see [Taskfile.yml](Taskfile.yml)'s header for why it is serial rather than concurrent and for `task`'s exit-code convention. "CI job (step)" names the `.github/workflows/test.yml` job and step that runs the same target, or the other workflow where the row names one.

| Taskfile target | CI job (step) | PRD requirement or ledger row |
|---|---|---|
| `check:ci-covers-gate` | `compile-checks` ("Check that CI runs every gate step") | Hosted and local gate stay the same |
| `check:public-content` | `compile-checks` ("Check public content") | M9 eventual-public hygiene criterion (not a "Required in CI" bullet) |
| `scan:secrets` | `scans` ("Scan full history for secrets") | Required in CI: repository secret scan (full history, merge resolutions included) |
| `check:integration-settings` | `app-and-route-slice` ("Verify Integration build settings") | Required Apple Development fixture: confirm the Integration build omits `get-task-allow` and every other debug trust weakening, checked structurally without needing a signing identity; also guards that Release never enables `ZEO_SIGNED_INTEGRATION` or `ZEO_FAKE_HELPER_TRANSPORT`, and that the signed scheme carries no LLDB launcher; covers the app, helper and OpenConnect runner targets, and that neither Integration nor Release defines `ZEOVPN_ADHOC_RUNNER` |
| `check:signed-verifier-controls` | `app-and-route-slice` ("Test signed verifier entitlement controls") | Hostile controls for XML entitlement extraction, inspection failures, forbidden entitlements and signing order; also runs `check:live-app-controls` for actual package compiler flags, live code in each architecture and rejection of ad hoc live artifacts |
| `check:signing-identity-controls` | Included by `check:integration-settings` | Valid identity SHA-1 must match the exported Apple Development certificate with the configured subject OU; a display-name member identifier is insufficient |
| `test:private-content-scanner` (about 2-4 minutes, load-dependent) | `compile-checks` ("Self-test the private-content scanner") | M9 eventual-public hygiene criterion, self-test only (fake literals; the real scan needs a local pattern file and never runs in CI) |
| `test:scan-deps` (a few seconds) | `scans` ("Self-test the dependency scan with a stub grype"), and `scan-deps` in `.github/workflows/scan-deps.yml` ("Self-test the dependency scan with a stub grype") | PRD #3 M2 follow-up: the dependency scan's verdicts, offline with a stub grype and no database: a clean pass listing ignored matches, a stale ignore rule, a missing scoped-ignore probe, a named High match, a missing control CVE, a control or threshold control that does not fail, a grype error, the wrong grype version, and the CI refusal |
| `test:find-tested-run` (a few seconds) | `scans` ("Self-test the search for an earlier run") | Which earlier run may stand in for the long jobs on `main`, offline with a stub `gh`: a run of someone else, of another commit or tree, or with a job that is missing or did not pass never does |
| `test:checked-tests` (a few seconds) | `scans` ("Self-test the end of a frozen test run") | A hosted test run that prints nothing for 5 minutes, 10 with Thread Sanitizer, or 20 with the OpenVPN runner, prints the functions it stands in, ends and fails |
| `test:openconnect-build-lock` (about 10 seconds) | `app-and-route-slice` ("Test the stack build lock") | PRD #3 M2: the OpenConnect stack build lock, with stub builds: three concurrent waiters build once and all succeed, a holder killed mid-build releases the lock to the next waiter, and a leftover lock file blocks nothing |
| `build` | `unit-tests` ("Build modules") | Required in CI: SwiftPM build and unit tests |
| `build:release` | `compile-checks` ("Build modules in the release configuration") | PRD #3 M1: the release configuration is type-checked, so code only the signed path compiles cannot rot; PRD #3 M2: the release `RunnerTrust` objects carry no ad hoc verifier marker |
| `test` | `unit-tests` ("Run unit tests") | Runs `test:engine-driver` first, which runs `deps:openconnect` and builds the test-only auth runner (CI restores the stack that the job `openconnect-stack` saved on `main`, or builds it), and `test:live-session-runner` last. Required in CI: SwiftPM build and unit tests; profile endpoint, schema, migration, corrupt-store recovery, cleanup-manifest, and future-version fixtures; Keychain query and state-machine tests through a fake store; XPC envelope, size, field validation, and wire and protocol versioning; helper lease ID, CSPRNG failure, domain-separated verifier, constant-time comparison, traversal, cross-profile isolation, lost-capability recovery, and unregister tests in a non-root harness; runtime concurrency, stale-event, credential transaction, and independent cleanup tests; secret sentinel scan over serialized state, logs, errors, and diagnostic descriptions. Also every "M8 lane ledger" secret-sentinel row (copyable adapters; profile files and diagnostic export; journals; logs and process arguments, via a repository-wide static API scan; errors and envelopes) |
| `test:openvpn-runner` (about 90 seconds, 3 to 5 minutes more the first time) | `openvpn-runner` ("Run the OpenVPN runner's tests") | PRD #125 M1: runs `deps:openvpn` first, then builds an OpenVPN 2.5 test server and runs the runner's own package against it on this Mac: certificates, encryption, old settings, refusals, packets both ways, routes and DNS as typed data, time limits and stops. No sudo, no tunnel interface and no other network. No app contains the runner yet |
| `test:live-session-runner` (about 100 seconds) | Included by `test` | PRD #20: the live session runner (`Scripts/run-live-session`) against a stub broker, a stub fixture gateway and a fake host and app in temporary folders, with no sudo, app, network, `/Applications` or terminal: argument and private-file refusals, the manifest and its digest, the ready and step protocol, the recoverable app replacement, the fixture phase and the unattended checks, grading and exit statuses, Ctrl-C as an abort, and redaction only in the shareable summary |
| `check:move-only-secrets` | `compile-checks` ("Check move-only secret wrappers") | "M8 lane ledger": move-only wrappers carry a constant `redactedSummary` and no diagnostic conformance |
| `check:forged-removal` | `compile-checks` ("Check the internal unregister and live seam are unreachable from another module") | "M8 lane ledger": cleanup and gated unregister orchestration (the must-not-compile check for forged unregister evidence) |
| `build:live-xpc` | `compile-checks` ("Build modules and tests with the live XPC lane compiled in") | Runs `deps:openconnect` first. "M8 lane ledger": the live daemon lane row. This job compiles the live lane as a type check only; it never runs it |
| `test:route-slice` | `app-and-route-slice` ("Run the route-slice suites with the opt-in slice compiled in") | Runs `test:engine-driver` first (which builds `deps:openconnect`). PRD #4 route-only slice: builds with `-DZEOVPN_ROUTE_SLICE` in its own scratch path and runs the helper core, helper client, IPC codec, runtime, OpenConnect engine, UI and app control test targets (`ZeoVPNHelperCoreTests`, `HelperClientTests`, `PrivilegedIPCCodecTests`, `VPNRuntimeTests`, `OpenConnectEngineTests`, `ZeoVPNBarUITests`, `AppControlTests`) plus the real app-to-helper journeys (`OpenConnectEndToEndTests`, with in-memory routing seams), so flagged code is compiled and tested on every gate |
| `test:tsan` (about 2 minutes) | `thread-sanitizer` | Runs `test:engine-driver` first, then the suites that fork (the launch shim and the DNS fixture launch) serially, then their exact complement, in separate sanitized processes, because a fork under the sanitizer can deadlock against another thread holding an at-fork lock; the second phase reuses the sanitizer-built bundle. All existing assertions and sanitizer exclusions are retained. Required in CI: runtime concurrency, stale-event, credential transaction, and independent cleanup tests, confirmed race-free. A red run with a ThreadSanitizer report is a real race and needs a fix, not a retry. Without one, diagnose the failure or stall rather than retrying it away: a readiness wait (30 s) that timed out under host load and a sanitizer or at-fork lock wait are distinct possibilities |
| `privileged:self-test:checks` | `app-and-route-slice` ("Self-test the privileged lanes") | Runs `privileged:build` (which runs `deps:openconnect`), then the lane self-tests: role guards, the non-root refusal of the root cases, and root/UI/crypto linkage controls. It skips `test:engine-driver`, which `test` already ran; `privileged:self-test` is the same check with the driver build first. It rebuilds the debug lane executables in the worktree it runs in: one whose inputs changed is relinked with SwiftPM's debug signature, replacing any re-signing, while an unchanged one is kept as is; after a gate on a changed tree, rebuild any lane artifact pinned for a live session |
| `app:build` | `app-and-route-slice` ("Build unsigned universal app") | Runs `deps:openconnect` first. Required in CI: Xcode app and helper build for the declared architectures |
| `app:verifier-controls` (after `app:build`) | `app-and-route-slice` ("Test bundle requirement controls") | Required in CI: negative ad-hoc requirement evidence, a hostile control for the row below, plus daemon-plist and fake/double-absence hostile controls, and a planted control for each OpenConnect runner assertion in the row below except the Team ID and CDHash-format checks, which no fixture can trip without a signing identity or a malformed signature |
| `app:verify` (after `app:build`) | `app-and-route-slice` ("Verify app bundle") | Required in CI: bundle-layout and property-list inspection without daemon registration; requirement-string grammar, exact identifier/Team substitution, and forbidden-entitlement clauses; on this unsigned invocation, also confirms an ad hoc signature with no Team ID. PRD #3 M2: the OpenConnect runner is the only file in `Contents/Helpers`, universal, ad hoc signed with the hardened runtime and no entitlements; its per-architecture CDHashes and the ad hoc verifier marker are in every slice of the app and helper; the runner holds no build-machine path; the licence inventory and texts ship in `Contents/Resources/ThirdPartyLicenses` |
| `check:private-content` | Local only; not in `gate` | M9 eventual-public hygiene criterion: private organization names and hosts (CI has no pattern file) |
| `live:session` | Local only; not in `gate` | PRD #20: the unattended live session itself, as the desktop user with one sudo password (needs a frozen `app:build-live` app for the same SHA) |
| `scan:deps` | CI only; not in `gate`: `scan-deps` in `.github/workflows/scan-deps.yml` ("Scan the pinned OpenConnect and OpenVPN stacks for vulnerabilities"), also weekly | PRD #3 M2 follow-up: published vulnerabilities in the statically linked OpenConnect stack (gmp, nettle, libtasn1, GnuTLS, OpenConnect), and in the stack of the unfinished OpenVPN runner (OpenSSL, LZ4, OpenVPN 3 Core; Asio has no entry in the database and is named as not covered) |

`scan:secrets` (`Scripts/scan-secrets.sh`) requires an exact `gitleaks` version on `PATH`, matching the CI pin, so local and CI runs apply the same rules; it scans every ref and merge resolution with the default rules forced (a `.gitleaks.toml` or `.gitleaksignore` in the tree cannot allowlist anything) and self-controls with planted fake keys before trusting a clean result. Run locally it also sees unpushed branches and other worktrees, so it is stricter than CI. `check:private-content` (`Scripts/check-private-content.sh`) scans file contents, paths, commit messages, and author/committer identities against a pattern file of literal, case-insensitive organization names and hosts kept outside the repository at `${ZEOVPN_PRIVATE_PATTERNS:-$HOME/.config/zeo-vpn-bar/private-patterns.txt}` (one literal per line; `#`-prefixed and blank lines are skipped); it fails closed if that file is missing, empty, or unreadable, if its resolved location (symlinks followed) is inside the repository, or if it has more than one hard link; it never prints a matched literal, only the pattern's index and the finding's location.

`scan:deps` (`Scripts/scan-deps.sh`) builds a CycloneDX SBOM from `ThirdParty/openconnect-stack.pins` and `ThirdParty/openvpn/stack.pins` (`Scripts/generate-openconnect-sbom.sh`, one component per pin with its NVD CPE and SHA-256) and matches it with an exact `grype` version; a match at high severity or above fails it and is named by component, version and vulnerability. It runs only in CI (it refuses without `CI=true`, `GITHUB_ACTIONS=true` and `RUNNER_TEMP`; the refusal guards against accidents and is not a security boundary), because it downloads a 3 GB vulnerability database on every run, and it stays out of `gate` because its verdict changes as CVEs are published against unchanged pins; the weekly scheduled run surfaces those. Before the real scan it checks that every component at an old release still matches a known CVE, and that a component whose worst match is High alone fails the scan. `test:scan-deps` (`Scripts/test-scan-deps.sh`) tests these verdicts offline with a stub `grype`. `ThirdParty/openconnect-stack.vuln-ignores` holds reviewed false positives, each scoped to one component, its exact pinned version and one vulnerability ID with a reason; a rule that stops matching, for example after a version bump, fails the scan until it is reviewed.

The current M8 pass/blocked status for every control above lives in the PRD's ["M8 lane ledger"](prds/1-secure-application-foundation.md#m8-lane-ledger-2026-09-24); this file does not duplicate it.

The Apple Development fixture and live daemon lanes are separate maintainer gates. The fixture does not prove daemon registration. The explicit signed local lane defines `ZEOVPN_LIVE_XPC` for package targets and has measured registration, trusted health, and two OpenConnect tunnels up at the same time and torn down one after the other. In a separate build the user reported that one GlobalProtect login was saved, used again after a restart of the app, and forgotten. Full acceptance still needs other credential cases, the reverse disconnect order, and the remaining negative, cleanup and dedicated-account controls; distribution acceptance is separate. Never substitute ad hoc signing or weakened peer requirements. See [Signed verification](docs/signed-verification.md) and [Configurations/README.md](Configurations/README.md).

## OpenConnect local verification

The in-process integration tests exercise the real auth and tunnel runners,
runtime, client, codec and helper while injecting only privileged kernel and
identity seams. `task test` includes those journeys and their sentinel
controls. They do not replace a root run or the live daemon lane.

The separate debug lanes are prepared and checked as the desktop user.
`privileged:build` prepares the stack and builds the crypto-bearing desktop
fixture from its nested package, then stages it beside the root lane.
`build`, `build:release` and `app:build` also build or reuse the stack first:

```sh
export PATH="$PWD/.devbox/nix/profile/default/bin:$PATH"
task privileged:build
task privileged:self-test
task app:build
task privileged:command
task privileged:accessibility
```

The command targets print instructions; they do not run sudo or grant privacy
permission. The root command installs only the built lane products into a
fresh root-owned directory and runs that copy, leaving no root-owned build
directory. Disconnect other VPN clients before local cases 1-8 because the
lane compares global route snapshots. The root lane refuses a registered
production helper, unexpected reserved-UID processes or unsafe state paths.
It tests interfaces, drops/limits, sweeps, recovery, identity descriptors and
runner staging. Live configuration and secret prompts use a separate dropped
desktop agent. The AX executable is always unprivileged and links neither
the helper core nor its launch shim or gateway fixture.

Of these, `gate` runs only the self-test checks (`privileged:self-test:checks`, after `test`); the others are outside it. Release lane executables refuse execution.
Root, real-gateway, actual-certificate, Accessibility and visual results must
be recorded separately from build/self-test evidence. See
[Verification](docs/verification.md) for exact commands, cleanup, measured
evidence, the user session list and residuals. Keep real hosts, usernames,
pins, certificates and secrets outside the repository; record sanitized
named-case results only.

## Security

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md) instead.

## Conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
