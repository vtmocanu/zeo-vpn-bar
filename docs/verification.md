# OpenConnect verification

## Unprivileged checks, 2026-10-05

The integration journeys run the real runtime, OpenConnect adapter,
verified auth child, client, wire codec, helper router, lease coordinator,
supervisor, and real tunnel child against a local TLS fixture. It verifies
password and client-certificate authentication, a GlobalProtect second factor,
concurrent profiles with distinct passwords/cookies, failover, terminal pin
failure, session rejection, cancellation, connection invalidation, metadata,
the recorded host-address/MTU application request, child reaping and descriptor
closure. The actual app model consumes the runtime events and details.

The test injects interface creation/address ioctls, the assigned-address
table, account lookup, and desktop-user process launch/enumeration. Reserved
UIDs are virtual in this test. Runner staging uses the real stager and
verifier with a test-directory anchor. The tunnel uses a datagram socket
pair. This does not prove root privilege drops or real interface creation.
The certificate ownership seam maps the requested reserved file
owner to the desktop user through an injected `changeOwner` operation; every
other file-system primitive remains real. That mapping cannot prove access
as the dropped UID. The W1 process seam refuses to spawn a sweeper, so these
journeys exercise the production sweep fallback only. Real sweep children
and identity-wide signals require root case 3.

Both lane executable targets build in debug. The root executable's self-test
checks role, invoking-identity, and executable ownership rules. A symbol scan
requires no OpenConnect or crypto-stack symbols in that executable, with the
real runner as a positive control. Both Release entry points refuse lane
execution. The accessibility executable is separate and refuses root.
The crypto-bearing desktop gateway fixture has its own nested package under
`Tests/PrivilegedGatewayFixtures`. `privileged:build` prepares the OpenConnect
stack, builds that fixture in `.build/privileged-gateway-fixture`, and stages
its executable beside the root lane for fixed-role controls and installation.
Plain root `build` and `build:release` do not require the stack. The framing
library is shared through an independent test package, without source symlinks
or added root products. It depends on Darwin/Foundation only; root-side parity
controls check its helper-frame cap against the production wire contract.

## Sentinel channels

Each configured profile has different login, passphrase, cookie and challenge
markers. The certificate journey additionally uses its actual encrypted
PKCS#12 bytes as a marker and proves they reach the helper start and the
encrypted file. Only explicitly identified encrypted copies are exempt from
the persistent-file absence scan.

The checks capture helper requests before handling and client wiping, helper
responses and transport errors, forwarded tunnel commands, validated tunnel
events, the kernel argv/environment of each auth and tunnel child, runtime
events, app view-state mirrors, diagnostics, and files in the owned app/helper
sandbox. Serialized capture of the combined stdout/stderr stream covers the password, challenge and
certificate journeys. A separate descriptor control proves both streams are
observable; runner stdio remains `/dev/null`. The repository source ban is the
separate unified-logging instrument.

Every forbidden channel has a control planting each relevant marker into a
copy of the actual capture. Those planted controls prove the scanner, not
capture of a secret that was never emitted there. Password-journey logs check
only the login and cookie markers; certificate and challenge journeys check
the additional secrets they actually use. Captured bytes are scanned and then
replayed to saved stdout only after bounded completion and a passing scan.
An incomplete, overflowing or secret-bearing capture produces a fixed notice
instead of raw replay. Additional controls cover chunk boundaries under an unfamiliar
JSON field name, byte-array view-state copies, and a borrowed wire buffer wiped
after capture. Legitimate cookie/passphrase/identity travel must be observed,
so a recorder retaining already-wiped bytes cannot produce a passing result.
Auth credential travel is measured at the TLS fixture request, not an auth
socket recording. Tunnel event captures re-encode validated events; they do
not claim to retain rejected raw frames.

Plain-text base64/base64url scans include all three byte alignments, with
planted controls for arbitrary prefix/suffix bytes. The tests retain a bounded
three-minute per-test lifetime; fixture gateway holds allow that lifetime plus
30 seconds for cleanup. Readiness waits remain 30 seconds. A measured TSan
concurrent-profile run spent 29.2 and 26.0 seconds in its two sentinel audits,
which exceeded the original 40-second gateway hold; that fixture timeout was
corrected without changing the journey assertions.

The wrong-pin case verifies the generated certificate against the fixture's
in-memory CA. That CA is not installed into system trust. Rejection of a
publicly trusted certificate uses a separate opt-in real-runner check.

The additive legacy PKCS#12 fixture uses 3DES bags, a SHA1 MAC and matching
key/leaf `localKeyID` attributes. The real import validator and both TLS runner
modes accept it. The original PBES2 fixture remains unchanged and still tests
the recorded import refusal. These synthetic results do not establish whether
the maintainer's actual certificate imports.

## Local lanes

The root executable now contains a desktop auth-agent role using the real
runtime, adapter, importer, verified auth runner and helper client. Its local
relay preserves helper request/reply bytes, serializes RPC reads and locks
whole-frame writes shared with fixed progress events. Malformed replies close
the channel; a later send is refused. Self-tests cover empty and maximum-size
round trips, concurrent RPC/progress traffic, malformed-input child refusal,
forced kill, reaping and repeated teardown after reaping. These controls do
not establish an authenticated root journey or a clean runtime disconnect.
The auth agent announces readiness after the kernel signal source registers.
Its parent checks the exact readiness frame under one absolute deadline;
missing or malformed readiness requires a direct kill and reap. This corrects
a control race where SIGTERM could terminate the child before its handler
was installed. After the correction, 200 ordinary and 20 ThreadSanitizer
self-test repetitions passed. Child stdio remains `/dev/null`; sanitizer
output observations cover the parent stream.

The root file helpers copy the test probe without following links, compare
SHA-256 digests before each reserved-UID launch, and clean only entries under
an owned directory descriptor, with entry/depth bounds and no device crossing.
Unprivileged controls observe matching copies, a changed hash after mutation,
symlink refusal, and outside file/directory targets surviving cleanup. The
probe and survivor use the production C drop with fixed test roles; their
actual root launches passed in the user session below. The survivor's terminal framing and
absolute deadline have unprivileged controls. Probe observations include
core, file-size and process limits, and the expected numeric schema fits the
bounded progress frame.

Root preflight code refuses directory records, lookup errors, reserved-UID
processes, a live helper, failed process inspection and fixture address overlap.
Its parsing and policy controls run without root. The root lock, process
inventory, interface/ioctl and route checks ran as root on macOS 26.7 with the
local cases below. The root entry covers local cases 1-8, with the invocation lock,
interrupt handling and owned-resource cleanup. After a case that failed, the
lane reports `case-failed-owned-resource-cleanup-complete` when what its cases
owned is proven gone and no clean-up attempt failed; the cause and the exit
status follow. The clean-up, after cases that passed too, ends with a comparison
of the whole route table with the one before the first case (not yet run). A new row that can be the lane's own
makes the clean-up incomplete. Any other difference is reported as a
`route-delta` with `none-of-this-lane`: no new row is the lane's. Another program
probably changed the table; removed rows are listed too. The case that saw it
still failed. It does not cover the staged root-owned programs, which are
removed afterwards and have a failure record of their own. A non-root invocation refuses
before installing handlers or touching root state. The live entry ran separately
and concurrently for both configured real gateways in the user session below.
Preflight also refuses a registered production helper launchd job, including
one that is currently stopped. Every new coordinator may run the production
full-range startup sweep, so preflight is refreshed immediately before each
construction. The degraded case permits only its ledger-owned survivor's exact
PID, UID and start time; any other reserved process still refuses.
Root case bodies now compile for isolation/limits, survivor sweep and UID reuse,
and startup with a corrupt journal or unverifiable store. Their actual root
execution passed. The parent relay has an unprivileged real-client/router
control, with malformed helper data and terminal trailing-byte refusal controls.
Compilation does not establish a root-case result.
Case 7 adds one fixed documentation IPv4 host route scoped to a lane-owned
addressed utun, then removes its address and invokes the actual production UDP
route probe in the desktop fixture. It refuses an existing exact target, checks
the whole-table delta, deletes that scoped route and verifies the pre-case
table after detach. The routing socket write result is authoritative; it does
not wait for an echo. A non-root control refuses the route operation without
mutation. The root result is explained: UDP connect still succeeds after
address removal, so natural EADDRNOTAVAIL was not produced.
The helper-context fallback case injects only sweeper-launch refusal; kernel
inspection, enumeration, signal and parent reaping remain real. The separate
SIGKILL tunnel case requires the supervisor's recorded signal exit and interface
absence before cleanup. Staged generation names, ownership, modes and directory
traversability are checked. These root assertions passed in the user session.
The helper-kill/restart case is prepared in a separate fixed root-only driver
role, with the same installed lane binary, empty environment, fd3-only channel
and null stdio. The driver requires a root lane parent matching its socket peer
PID and credentials. The parent keeps the desktop agent and fixture and relays
helper envelopes without changing their bytes; snapshot requests share the
serialized driver channel. The fixture holds the authenticated CSTP CONNECT
response, before `tlsConnected` or `up`, and the parent requires the real 0400
file and journal record before the kill. It kills only its unreaped driver child, then gives
the orphaned runner 15 seconds from that kill to leave by EOF. Kernel start
identity, UID inventory and interface departure are checked without claiming
to reap the orphan. Survival fails before any owned-UID cleanup sweep.
The parent requires the 0400 identity file and engine journal record to remain
before a fresh production coordinator removes them through startup recovery;
it then recovers the stale lease and checks journal and UID cleanup. The root
case passed in the user session. Non-root controls cover role/launcher refusal, bounded
setup/snapshot fields, byte-preserving RPC and malformed-reply closure.
The synthetic parent now compiles password and certificate journeys using
the desktop fixture and auth agent, the real helper router and production
root environment. It checks the running tunnel's UID, executable path and
code identity, then requires engine reaping and interface disappearance
before registry cleanup. While connected, it reads the interface's addresses,
netmasks and MTU through `getifaddrs` and `SIOCGIFMTU`, requiring exactly the
pushed IPv4 host address with a /32 mask and MTU 1400. The read-only kernel
instrument runs against loopback in the self-test; planted controls reject
an absent or extra address, a subnet mask and a different MTU. A shortened
Darwin IPv4 netmask is zero-padded within its supplied length, with a control.
Setup parsing has valid and malformed controls;
the actual root-case results are recorded below; these controls alone do not
establish a root journey or interruption result.
Certificate reconnect preparation holds the second authenticated TLS response
until the real runtime reports reconnecting, then requires metadata completion
and the same kernel runner identity and host/MTU. A targeted wrong-passphrase
attempt bypasses authentication explicitly and uses the real typed helper lease
operations, with encrypted fixture bytes. It records the inherited identity
descriptor's owner, GID and mode, the kernel runner observation and successful
start handoff, then requires no client-certificate success or cookie at the
fixture and complete teardown. The actual helper exit reason is reported;
it is not predicted from the unprivileged baseline. Progress/order, setup
mode and malformed-outcome controls run without root.
The printed command first installs the lane, desktop fixture and Development
runner root-owned, mode 0555, into a fresh root-owned 0755 directory under
`/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9/bin.*`, then
runs that lane copy. The lane parent is installed root:wheel 0755, and the
temporary bin directory's group is explicitly changed to wheel before chmod
0755; inherited BSD directory groups are not assumed. Root execution
refuses other paths, writable components, symlinks, or different ownership and
modes. The command takes the Development runner as an installation source;
the harness uses the installed copy and accepts no unused application argument.
The bin directory is removed when the invocation ends.
The lane derives its architecture pins from that installed Development runner
and uses the production verifier for staging and running code. Each installed
copy is only as trustworthy as its source build. These comparisons do not
establish build provenance or exercise the signed verification path. The lane
reports `pins-from-root-staged-development-build`.
Before root cases 1-8, disconnect other VPN clients. The host-address case
compares the whole routing table, including routes on other interfaces and
loopback, before/after address assignment, removal and final interface detach.
Only flags/expiry of host neighbour/cloned rows (L/W) on other interfaces,
including MAC-gateway host rows on lo0, are normalized; B/S remain observable,
and R remains observable except on link-layer neighbours off any tunnel. This hides
other flag-only changes on foreign host-cache rows. Their destination, gateway
and interface remain observable. Additions/removals and every change to the test interface,
protected destinations or default routes still fail, with planted controls.
This Mac's own IPv6 addresses on an `en`, `awdl`, `llw` or `nan` card are the other
exception: macOS adds and drops them by itself. Such a row is on lo0 with only the
flags UHL or UHLI (a small `i` is ignored), no expiry and the card's hardware address,
and `getifaddrs` shows that address on that card before or after the table is read. If
it cannot be read, the row counts. Documentation addresses and those of any other
interface never count as such. A changed one fails nothing and is named in a
`route-delta` record whose site ends in `-own-addresses`.
The optional desktop route probe calls this exact normalization. A 2026-10-05
sample (120 snapshots, 60 seconds) recorded zero non-tunnel changed snapshots
and one other-tunnel changed snapshot; no spurious non-tunnel change remained.
The sampling partition does not exclude tunnel changes from root comparisons.
The separate accessibility executable mounts the production views and provides
fixture-policy controls; its external AX and visual results remain user-assisted.
The desktop gateway fixture
now builds independently, refuses root and validates a real synthetic legacy
identity through the importer. The shared local handoff checks type-specific
length caps before allocation and has memory and socket controls for malformed,
oversized, unknown, truncated and trailing frames, plus a valid round trip.
A native fixed-role launcher runs the fixture with an empty environment and
`/dev/null` stdio. Its same-user exec/refusal path is measured without root;
the root groups/GID/UID drop passed as root on macOS 26.7. The printed sudo command
does not execute sudo. Do not treat a build or a self-test as a root-case pass.

- macOS 15, the oldest supported version: not run yet, no host.
- Current macOS local root cases 1-8: passed as root on macOS 26.7.0, including
  the rerun at `aa3ea30`, exit 0, with the explained and measured results below.
- Live GlobalProtect slot alone: passed on macOS 26.7 (real runner, reserved UID,
  kernel address and MTU, cookie accepted, no unfilled login form, clean teardown).
- Live AnyConnect slot, concurrent real gateways and real certificate import:
  passed in the user session below.
- Hosted accessibility: passed within the documented-text-attribute scope;
  Development app reachability failed on a documented `AXIdentifier` read.
  Combining-mark overdraw: visual review at full size passed, no overlap.
- Signed helper and live daemon: blocked by the signed-lane prerequisites.

Only sanitized named-case results belong here. Do not record real endpoints,
profile names, usernames, pins, secrets, or private screenshots.

## Live-run preparation

Build with `task privileged:build` and `task app:build` as the desktop user.
Create a private config in an existing canonical directory outside any Git
repository (use the real path, rather than a symlink such as `/tmp`):

```sh
.build/privileged-lane/debug/ZeoVPNPrivilegedLane --live-template /absolute/private-directory/m9.json
```

The command creates a new 0600 file and refuses to overwrite an existing file.
Fill its fixed slots locally: A is GlobalProtect gateway mode; B is
AnyConnect with a client certificate. A config may hold only the slot or
slots one run uses; delete the other row for a single-slot run. Provide endpoints, full server pins,
usernames and the absolute certificate-file path only. Choose a neutral config
filename and directory name: the `--live` argument is visible in process
arguments and sudo's log, even though its contents are not printed. Never put passwords,
passphrases or second-factor answers in the config. The desktop loader refuses
symlinks, hard links, other owners or modes, unknown fields and files over
32 KiB. Keep the certificate outside the repository too.

Print the installation and live command, then run those printed commands.
The last argument picks the slots: `A` (GlobalProtect alone), `B` (AnyConnect
alone) or `AB` (both concurrently, the default):

```sh
Scripts/print-privileged-lane-command.sh --live /absolute/private-directory/m9.json A
```

Run the printed live command directly in the terminal, without piping it to
`tee`. With sudo's pseudo-terminal handling, piping output can prevent
keystrokes from reaching the masked prompts. For a transcript, use `script -q`
with a private log outside the repository; it records output only. Never use
its `-k` or `-r` options, which record typed input.

The root process passes only the config path and the slot selection to its
dropped desktop agent, which refuses a config whose slots differ.
That agent opens the invoking terminal, masks secret input, and uses the real
profile store, importer, credential store, runtime, adapter and verified auth
runner. Credentials are held in the lane's in-memory credential backend;
they are not remembered in Keychain. The current auth-start contract requires
a nonempty login-password slot even for the certificate profile, so both
profiles prompt for it. Certificate passphrases and gateway answers also use
masked terminal prompts. For a select field, sanitized, capped labels and
their numeric indices appear only on the invoking terminal; enter the chosen
index. Labels never enter the report. Terminal labels are bounded to 128
Unicode scalars and four nonspacing/enclosing marks per grapheme cluster.
Every selected profile must be connected (both
simultaneously for `AB`) before the parent verifies each real kernel runner,
reserved UIDs, installed host addresses and MTU. It then requests cooperative shutdown
and requires runner reaping, empty UIDs and interface departure.

The report contains slots A/B, date, macOS version, cookie lengths and grammar,
where grammar success means the production `EngineStartRequest` decoder
accepted that cookie. This is validation by construction, not an independent
second grammar check. It also records form categories and field kinds.
Autofill is behavioural evidence
(no unfilled login form presented), not per-field hit counts. Slot A is
expected to expose only `_challenge` forms, and slot B none; other forms are
reported as a finding. The measured gateway and certificate results are below.

To opt into the public HTTPS wrong-pin check, set `publicTrustControl.enabled`
to `true` locally and use a public host with a system-trusted certificate:

```sh
.build/privileged-lane/debug/ZeoVPNPrivilegedLane --public-pin /absolute/private-directory/m9.json DerivedData/Build/Products/Development/ZeoVPNBar.app/Contents/Helpers/io.github.vtmocanu.zeo-vpn-bar.openconnect-runner
```

This desktop-only case uses the actual Development auth runner, an intentionally
wrong pin and synthetic input. It requires the `pinMismatch` result before
HTTP login. A separate scratch control using the pinned OpenConnect stack with
system trust enabled was measured on 2026-10-05: no certificate callback
rejection, an HTTP response and an established TLS cipher, EXIT=0. The scratch
source and executable are not committed. This positive control establishes
system trust separately; it does not claim that the product enables CA trust.
The real Development runner's wrong-pin case also passed on 2026-10-05,
EXIT=0, with `pinMismatch` observed before HTTP login. Desktop runner pins
come from the Development bundle at start; this does not establish build
provenance or the signed path.

## Accessibility and visual preparation

`task privileged:accessibility` prints the desktop commands after the lane
and Development app have been built. The AX trust check applies to the
launching terminal app. If it already has Accessibility, no new grant is
needed; otherwise grant the terminal in System Settings, then run the separate
`ZeoVPNAccessibilityLane` client as the desktop user.
Use one running Development app instance and open its main window. The client
verifies its fixture host's executable path and user identity, waits up to
30 seconds for the two fixture windows, and reads the production window's AX
attributes externally. It checks a fixed allowlist of documented text and
potential-text attributes from Apple's HIServices `AXAttributeConstants.h`,
reading each only when advertised by the element. This includes title,
description, help, value, role descriptions, labels, placeholders, identifiers
and documented value collections. The source allowlist cites the header line
ranges. Children and title-label references are traversed fully within the
existing limits; failures in traversal or allowlisted reads remain fatal,
except the existing absent-value results.

On macOS 26.7, broad enumeration of SwiftUI attributes failed on `AXGrowArea`,
`AXTextualContext`, `AXRespondsToInteraction` and `AXMakeScreenRectVisible`.
`AXGrowArea` is documented non-text metadata; `AXTextualContext` has public
classification-enum evidence outside HIServices. Fields outside the documented
text allowlist, including undocumented attributes, are **unverified**. Their
values are not read. An `accessibility-coverage` record explicitly reports
`documented-text-attributes-only` and the count of advertised excluded names
on success and failure, including repeated names across nodes and attempts.
Parameterized text attributes, such as `AXStringForRange` and
`AXAttributedStringForRange`, are neither read nor included in that count;
they are also unverified.
Traversal attributes are checked and do not count as excluded. The probe uses
the same text allowlist and full traversal. Neither tree nor values are printed.

The host mounts the actual production gateway prompt, connection details and
diagnostics views. Text/password/select labels and the selected option use
hostile synthetic text; details use validated documentation addresses and a
domain, and diagnostics include literal Markdown characters. Required sanitized
values must be present and original hostile values absent. An unfiltered
control in a separate window must expose every planted raw value through AX and
fail the same safety policy. In-process self-tests check the fixture types,
expected/absent values and rejection policy. The external AX result requires
a user run; compilation is not that result.

The client separately reads the running Development app identified by its
bundle and Development path. This selects the reachability target, without
proving its code identity or a real gateway prompt in the app. The fixture
model is never started and its
prompt controls are disabled, so the fixture reads no real profiles or
credentials and opens no helper connection.

For overdraw, inspect the fixture's combining-mark row against the neighbouring
rows above and below, scrolling as needed. The production diagnostics renderer
receives six letters with 64 combining marks each. Record visible overlap as
pass/fail plus OS version; this is a visual result, not an AX-layout assertion.
Use only the neutral fixture for any screenshot, review it locally and do not
commit it. Close both fixture windows when finished.

## User session list

The lead presents this list after the preparation commit's gates and review.
Builds, self-tests, scans and the public-host pin control are unattended work;
they do not require the user to supply root or private credentials.

1. **Local root cases:** disconnect other VPN clients. Optionally run
   `task privileged:route-stability` first: it samples 120 snapshots over
   60 seconds through the exact lane normalizer and reports non-tunnel and
   other-tunnel changes separately, without printing routes. Other tunnel
   churn means another client should be disconnected; those changes remain
   fatal in the root cases. Then run
   `task privileged:command`, then execute its two printed commands in the
   same terminal. Paste the generated named-case JSON and exit status only.
   This includes interfaces/host routes, privilege drops/limits, survivor
   sweep, degraded startup, fallback kill, natural route probe, synthetic
   password/certificate/reconnect/wrong-passphrase, runner SIGKILL and helper
   kill/restart. A preflight refusal is a finding to resolve with the lead,
   not permission to bypass the check or unregister another helper.
2. **Real certificate in the app:** import the real
   encrypted identity into an idle AnyConnect profile as described in
   [Credentials](credentials.md#client-certificate-import), save, and record
   pass/fail plus the fixed UI error category. If decoding refuses a valid
   modern export, obtain or create the described legacy export and record
   that import separately. Do not provide the file, passphrase or screenshot.
3. **Real gateways, one at a time, then concurrently:** create the private
   template, fill slot A (and later slot B with the certificate path)
   locally, and print the live command as above. Run `A` first, then `B`
   after step 2, then `AB` for the concurrent journey.
   Execute its installation and live commands in the same terminal; enter
   the masked passwords/passphrase and second factor. Paste only the generated
   sanitized JSON and exit status. Actual endpoints, usernames and pins stay
   in the private config. The opt-in public-pin case is already measured and
   can be repeated without private credentials if desired.
4. **AX and overdraw:** use the launching terminal's Accessibility grant,
   adding one only if needed;
   `task privileged:accessibility` prints the fixture and Development-app
   commands. Open the Development main window, run the commands and record
   hosted-AX and app-reachability results separately, together with the
   documented-text-attributes-only coverage record. Attributes outside that
   allowlist remain unverified, even when the documented-field checks pass.
   Visually assess the
   combining-mark row and record whether it overlaps its neighbours. Close
   both fixture windows. Keep any neutral screenshot local.
5. **Final hygiene:** after all lane processes exit, confirm no `run.*` or
   `bin.*` directories remain. Recover interrupted runs only as documented
   below, restore the terminal if needed and remove the intentional lock and
   empty lane parent after verification is complete. Keep or securely remove
   the private config and encrypted exports according to your own retention
   policy; none belong in Git. If you added the terminal Accessibility grant
   for this session, remove it afterwards in System Settings > Privacy &
   Security > Accessibility. The lead records sanitized evidence and runs
   the final reviews, scans and `gate` before asking to merge or push.

| Carry-in | Current disposition |
|---|---|
| Degraded sweep, corrupt journal/unverifiable store | Passed as root on macOS 26.7 |
| Natural kernel route-probe errno | Explained as root: the kernel refuses a scoped route on an address-less utun, and a route left after address removal still lets the probe's UDP connect succeed |
| Dropped-UID identity descriptor, reconnect and wrong passphrase | Passed as root; a wrong passphrase ends with exit reason `sessionRejected` |
| Survivor sweep, UID reuse and process-limit behavior | Passed as root |
| Real utun/drop/path/fallback/staging checks | Passed as root; IPv6 host addresses also add interface-scoped link-local and multicast routes, removed with the interface |
| Real certificate import, PBES2/EC residuals | Actual certificate imported as provided in the Development app at `e567626`; no legacy re-export needed; profile references the stored identity. Synthetic PBES2/EC findings remain separate |
| Hosted AX and combining-mark overdraw | Hosted documented-text-attribute check passed at `165dfa1`; full-size visual check passed with no overlap. Development app reachability has the documented-attribute finding below |
| Portal endpoint explanation | Documented; returned unlisted gateway is refused |
| Partial PID-match record visibility | Follow-up: no existing helper-to-app wire channel |
| Signed verifier/Keychain/launchd process-group lanes | Still blocked with PRD #1's signed/live daemon work |
| Root lane on the oldest supported version (macOS 15; macOS 14 until 2026-12-31) | Not run: no such host available |

Prepared assertions and successful controls do not close a pending hardware
result. Independent whole-milestone review/audit and G3 remain lead-owned.

## User-session results, 2026-10-06

These are user-run measurements on macOS 26.7.0. Build and self-test results
are separate evidence. No host with macOS 14, then the oldest supported version, was available.

| Check | Build revision | Measured result |
|---|---|---|
| Local root cases | `0fe94f7`, rerun `aa3ea30` | Passed, rerun exit 0; all cases passed or retained their explained/measured dispositions. Host-address routes passed under the tightened IPv6 classes; IPv6 attach routes were observed, confirming the lo0 UHLI numeric-link gateway inference |
| Actual client certificate import | Development app `e567626` | Passed as provided; no legacy re-export; profile references the stored identity |
| Live slot A, GlobalProtect with Duo push | A21 | Passed; cookie length 118, grammar accepted, clean teardown |
| Live slot B, AnyConnect with client certificate | `cb779cd` | Passed; connected, cookie length 63, grammar accepted, forms empty, clean teardown |
| Concurrent live slots A and B | `cb779cd` | Passed at 09:58:58Z; both connected, cookie lengths 118 and 63, grammar accepted, forms empty, clean teardown |
| Hosted accessibility | `165dfa1` | Passed: production attribute text sanitized and unfiltered AX control rejected. Documented text attributes only; 3,195 advertised excluded names counted across reads, not distinct names. Undocumented attributes remain unverified |
| Development app accessibility reachability | Lane `165dfa1`, app `e567626` | Failed: `AXObservationFailure.unavailable`, attribute-value operation, `AXError.failure`, documented `AXIdentifier`, depth 2. No exception added and no further user run requested |
| Combining-mark overdraw | User visual review | Passed at full size, no overlap |
| Cleanup | End of session | Leftover binary directory, lock and lane parent removed; no reserved-UID records or processes; no tunnel holding an address. Private configuration and helper scripts remain outside Git under the user's retention policy |

Two earlier slot B attempts failed because of a private configuration slot-set
mismatch and incorrectly entered secrets. The latter exposed the live failure
frame-ordering defect fixed in `1c5287a`; the successful live runs above used
`cb779cd`, and the later root rerun used `aa3ea30`.

Follow-up findings, recorded without fixes:

- Wrong certificate passphrase maps to `sessionRejected` (A20).
- Development app `AXIdentifier` read fails on macOS 26.7.0, as measured above.
- A stalled first-try GlobalProtect reconnect still shows Connected (A21 residual).
- An AnyConnect reconnect to a cached peer that stalls before TLS negotiation
  still shows Connected until the kernel connect attempt completes or fails.
  The TLS-start classification fixes the later handshake stage only.
- M7 A9's unexplained TSan stall recurred in A19; it remains a follow-up finding.
- The resolution-failover fixture's receive timeout recurred under high host
  load at `94cf1cf`: normal 1,219 tests passed; TSan ran 1,219 tests and failed
  `aResolutionFailureTriesTheNextCandidate` with errno 35, with no sanitizer
  report. It then passed 20 isolated TSan repetitions (8.0–11.5 seconds,
  mean 9.1 seconds). The fixture uses a 15-second per-read socket timeout;
  host DNS resolution and scheduling affect arrival of the next frame.

The hosted AX pass has limited scope: it does not establish Development app
reachability or coverage of undocumented attributes. Signed helper/live daemon
lanes and the root lane on the oldest supported version remain blocked by their existing prerequisites.

## Final unattended verification, 2026-10-06

The fresh detached-checkout gate at `80ac9b3` exited 201 after its TSan helper
stalled. Normal tests passed: 1,219 tests in 145 suites (128.675 seconds).
Two one-second samples showed multiple `__tsan::SlotLock` waits, with no
observed deadly-signal or symbolizer frames. A launch-shim test was waiting in
wrapped `fork` through libSystem/corecrypto atfork preparation and an unfair
lock; other launch tests were in TSan acquisition during assertions. This adds
launch-path evidence to the existing stall finding, without establishing the
lock owner or cause.

The lead authorized termination of only the stalled test helper and one TSan
rerun in the same checkout. That rerun exited 0: 1,219 tests in 145 suites
(175.639 seconds), zero sanitizer reports. Normal and rerun totals each include
one deliberately known issue from the never-opened-gate control. The remaining
app build, hostile verifier controls and bundle verification then all passed,
exit 0. The original TSan attempt has no completed test count and remains a
failed gate; passing recovery does not remove the follow-up finding.

## Cleanup and residuals

The root entry disables core dumps. SIGPIPE is ignored and every root report
uses the EPIPE-tolerant raw writer. SIGINT,
SIGTERM, SIGHUP and SIGQUIT request owned-resource cleanup. The cancellation
sources are registered at the start of the root entry, before path validation,
and restored only after final installed-directory cleanup. Cleanup still
attempts route removal, host-address removal and interface close after a
child, engine or sweep failure; incomplete teardown remains a failure and
retains the files. The invocation keeps each journey's ledger and cleanup
closure so a failed journey cleanup can be retried by its outer owner.

SIGKILL cannot run cleanup. After killing the lane, wait for runner EOF exit
and confirm there is no lane invocation or production helper using the files.
Also confirm the desktop auth agent has exited. If a killed agent left terminal
echo or canonical input disabled, restore the terminal before using it again:

```sh
stty sane
```

An aborted live run can retain profile JSON containing endpoints/usernames
and encrypted PKCS#12 copies under `run.*` until the recovery below removes
them. Do not paste those files into a report. The terminal input array reserves
its full bounded capacity before reading, so growth does not leave old
allocations unwiped; framework and runtime-internal copies remain the recorded
secret-lifetime residuals.
Check both real and effective identities without printing process names:

```sh
ps -axo uid=,ruid=,pid= | awk '($1 >= 34000 && $1 <= 34127) || ($2 >= 34000 && $2 <= 34127)'
```

If a process remains, investigate its ownership before proceeding. Once the
range is empty and no lane invocation is active, remove only the abandoned
lane directories (never the production helper's store):

```sh
sudo rm -rf "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9"/run.* "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9"/bin.*
```

The root-owned 0755 lane parent and its 0600 advisory `lane.lock` intentionally
persist. Closing the lock descriptor releases it. No `run.*` or `bin.*`
directories remain after a successful invocation. `/private/var/run` is not
used: its measured group-writable mode on this host fails the unchanged strict
parent check. A non-root self-test checks the real `/Library` ancestor chain.
After M9 is finished and no lane invocation is active, remove only the lock,
then remove the empty parent. `rmdir` refuses if any run/bin directory remains;
inspect and recover such leftovers using the commands above.

```sh
sudo rm -f "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9/lane.lock" && sudo rmdir "/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar.m9"
```

Descriptor-relative cleanup refuses device crossings, more than 4,096 entries
or depth 64. A desktop-user process flooding the owned `desktop/` directory
can therefore make cleanup fail closed and require the manual recovery above.
The relay accepts helper requests from the probe-copy auth agent without the
production peer code-signing check; framing/router validation and runner pins
still apply. This lane does not prove peer authentication or the signed path.
The documentation route's add and delete take the routing socket's `write()`
result, which the kernel returns synchronously, and await no echoed reply.
Removing the owned interface purges its route, and whole-table restoration is
checked.

## Local fixture gateways

Two local test gateways let the app's own connect, prompt and Keychain paths
run without a real gateway or a phone push. They are a test-only executable
role (`ZeoVPNPrivilegedGatewayFixture --serve-live DIR`), built from
`Tests/PrivilegedGatewayFixtures`, never part of the app bundle. They run as
the desktop user and refuse root.

| Slot | Listens on | Login | Pushes |
|---|---|---|---|
| A | IPv4 loopback, port 18443 | username and password | 192.0.2.10/24, split-include 192.0.2.0/24 |
| B | IPv4 loopback, port 18444 | username and password, then a one-time code | 198.51.100.10/24, split-include 198.51.100.0/24 |

Neither slot pushes DNS or a default route. Both accept only these published
dummy values, which are not secrets: username `fixture-user`, password
`fixture-password`, and for slot B the code `fixture-code`. Anything else gets
the login's failure form.

The state directory (mode 0700, owned by you) keeps each slot's server key and
CA, so each slot's server pin stays the same across starts; a new directory
gives new pins. Each start prints one JSON line per slot with its port and
pin, then only fixed event tokens, never request text. It stops on SIGINT,
SIGTERM, or end of input with `--stop-on-eof`. Exit statuses: `0` stopped on
request or end of input; `75` its run lifetime (4 hours) or a slot's attempt
limit (64 connections) ended it; `78` the state directory or a key file was
refused; `69` a port is in use; `77` run as root.

### Slots for more questions

`--serve-live-questions DIR` serves two other slots instead, for sign-in
screens that A and B do not produce. It takes the same options and prints the
same kinds of lines. Give it a state directory of its own. The setup below does
not know these slots: create a profile for one with `zeovpn profile add`, using
the port and pin from its readiness line.

| Slot | Listens on | Login | Pushes |
|---|---|---|---|
| C | IPv4 loopback, port 18445 | username and password, then the code `first-code`, then a second question with the code `second-code` | 203.0.113.17/28, split-include 203.0.113.16/28 |
| D | IPv4 loopback, port 18446 | username and password, then a list, where only "Fixture message" is accepted, and the code `fixture-code` | 203.0.113.33/28, split-include 203.0.113.32/28 |

### Slot with a client certificate

`--serve-live-certificate DIR` serves one slot, E, on IPv4 loopback, port
18447. It asks for a client certificate, then for the username and password of
slot A, and pushes 203.0.113.49/28 with split-include 203.0.113.48/28. The only
option is `--stop-on-eof`. The lines are of the same kinds, and the ones below.

It accepts one certificate: `slot-e-client.pem` in the state directory (mode
0600), without its private key. Without that file the start is refused with
status 78. Make the certificate and its key for the run in another private
directory, and copy only the certificate:

```bash
umask 077
KEYS="$(mktemp -d)"
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=client.example.com \
    -keyout "$KEYS/client-key.pem" -out "$KEYS/client.pem"
/usr/bin/openssl pkcs12 -export -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES \
    -inkey "$KEYS/client-key.pem" -in "$KEYS/client.pem" -out "$KEYS/client.p12"
cp "$KEYS/client.pem" DIR/slot-e-client.pem
```

Import `client.p12` in the app. After the run, delete that directory and
`slot-e-client.pem`.

For each connection with the right certificate, the slot prints
`certificate-accepted` with the SHA-256 of the one that the client sent. Any
other one ends the connection with `certificate-refused`, and none with
`certificate-missing`. The slot never has the private key or the passphrase.

### One-time setup

Start Zeo VPN Bar, then run this once from a terminal, as yourself:

```bash
Scripts/setup-live-fixtures
```

It builds the fixture, takes a lock in the state directory, starts the
fixture, and creates the profiles "Fixture Gateway A" and "Fixture Gateway B"
with `zeovpn profile add`, pointing at the loopback address with each slot's
pin. It records their IDs in `setup-state.json` in the state directory. Then
it checks each profile's saved password with `zeovpn connect`: when the app
asks for one, the script tells you to open Zeo VPN Bar, select the profile and
type `fixture-password` with Remember on (and, for B, then `fixture-code`,
which is never saved). Passwords reach the Keychain only through the app's
own prompt; the script never handles one.

It acts only on an attempt it started itself. A fixture profile that is
connecting, connected, waiting for input or owing cleanup when the setup
starts its check stops the setup with nothing started or cancelled: finish or
cancel it in the app first. Whenever its own connect ends, the setup waits a
bounded time for the profile to be inactive; if it stays active, the setup
names it and exits `4` without cancelling it. Every `zeovpn` call, and the fixture's start and
stop, has a time bound; a process past its bound is stopped and reaped.

Running it again changes nothing once both profiles are ready. An interrupted
run resumes: it reuses a recorded profile only when its name, protocol,
endpoint, username and pin match exactly, and adopts an unrecorded profile
only when exactly one has the slot's name and it matches exactly. Otherwise
it stops and names the differences; it never edits or deletes a profile.

Environment: `ZEOVPN` (the `zeovpn` tool; default the one on `PATH`, else
`/Applications/ZeoVPNBar.app/Contents/Helpers/zeovpn`) and
`ZEOVPN_FIXTURE_STATE_DIR` (default
`~/Library/Application Support/ZeoVPNBar Fixture Gateways`).

Exit statuses: `0` both profiles are ready; `1` a mismatch or a failure
(the message names it); `3` an entry in the app was not finished within 10
minutes (run it again to resume); `4` something it started may still be
running (a process it could not reap, or an attempt it could not cancel or
disconnect; each is named); `75` another setup is running; `64` not run in a
terminal; `77` run as root.

Measured so far: the stub-based setup tests, an end-to-end run of the built
setup role against a stub `zeovpn`, and a run against the real app, including
a rerun after an interrupted first run (issue #22).

## Live popover check

`ZeoVPNAccessibilityLane --live-check` clicks through the menu bar popover,
the main window's pages and the profile editor of the running app and reads the
result through the Accessibility API. It asks no questions. Run it on the installed app only with
somebody at the Mac, hands off the mouse and keyboard, and with other windows
closed or hidden, for at most 3 minutes. Any key, click or pointer move that is
not its own ends the run with status `75`, unless it comes within 0.3 seconds of
one of its own. It makes real clicks on the app's menu bar icon and on the
popover's New profile, Open, Details and Answer, because macOS 27 opens nothing
on an accessibility press of the icon and may leave the app behind others after
one of the rest. It
puts the pointer back after each click, and clicks only what is on top there. A
window that appears in the moment between that look and the click could still
get the click. Keys go only to the app itself. If
the popover does not open at all, the later checks are not tried. A
click elsewhere closes the popover; that check is then reported as `blocked`
and tried once more.

Before it starts: the app is running with a ready helper, no profile editor is
open, the fixture gateways are being served, and `Scripts/setup-live-fixtures`
has been completed. It checks all of this first, and that both fixture
profiles still point at this Mac's own gateways, that automatic reconnect is
off for both, and that `zeovpn` talks to the
app it clicks. No window but the main one may be open. The app's icon must also
be visible in the menu bar and not covered; the check waits up to 15 seconds
for it. If anything is wrong it stops before the first click, with the reason
in the `ready` line. `icon-not-visible`
means that the icon must be moved into the visible part of the menu bar, for
example because a menu bar manager hides it. Then start the check again.

```bash
ZeoVPNAccessibilityLane --live-permissions
ZeoVPNAccessibilityLane --live-check --pin-a PIN --pin-b PIN \
    --app /Applications/ZeoVPNBar.app --evidence /absolute/private/folder \
    --stop-gateways /absolute/stop --start-gateways /absolute/start
```

`--pin-a` and `--pin-b` are required: the pins the running fixture gateways
printed in their start lines. Both profiles must trust exactly those. Every
other option may be left out. `--stop-gateways` and `--start-gateways` name
two executables, called without arguments, that return when done; without them
the failed-connection check is skipped. `--fixture-state` names another
fixture state directory. The evidence folder must be yours with mode 0700.

- **What it touches:** only "Fixture Gateway A" and "Fixture Gateway B",
  matched by name and by the recorded ID. It saves and deletes no profile,
  never enters the one-time code and never quits the app. An editor it opens
  is cancelled. It imports no certificate: that step says `by-hand`, because the
  check has not found the path field of the system's open dialog yet. Only the
  rehearsal tries it, with a certificate it makes in a temporary folder. A failed
  import alone does not fail the rehearsal; if its dialog, editor or files cannot
  be put back, the exit status is still 2.
- **The main window:** it selects Helper, Checks and Settings in the sidebar and
  presses nothing on them. The window's selection is not put back.
- **The letter in the menu bar:** it has no text to read. If no other profile is
  active, the check expects the icon to be wider while the fixture profile is
  connected, and as wide as before afterwards; otherwise the
  `icon-wider-while-connected` line says `blocked`.
- **How it ends:** also after a failure, a time limit or an interrupt, it
  cancels its editor, ends its attempts and starts the gateways again. Both
  fixture profiles must then be `disconnected` or `failed` with no connection
  and no cleanup owed, and every other profile must be as it was. If a step
  cannot be put back, no later step runs. The hard limit of 3 minutes ends the
  run without clean-up.
- **Permissions:** the terminal app that starts it needs Accessibility.
  Screen Recording is only used for screenshots, which never decide a result.
  Neither command makes macOS ask. Screenshots show one window or the icon,
  but the popover lists all profile names: never commit or share them.
- **Output:** one JSON line per check with fixed words, never text read from
  the app.

| Exit | Meaning |
|---|---|
| `0` | Every required check passed; for `--live-permissions`, both are granted |
| `1` | A required check failed or stayed blocked; the state is clean |
| `2` | Something may be left over, or the hard limit of 3 minutes was reached |
| `64` | Wrong arguments |
| `69` | Not ready; nothing was clicked |
| `75` | The time limit, an interrupt or input by somebody else ended it; the state is clean |
| `77` | Accessibility is not granted |
| `78` | `--live-permissions` only: Screen Recording is not granted |

If a step does not pass, the evidence folder gets a `tree-<step>.txt` with
the roles, labels and frames the app reported, never what is in a field or an
open dialog. It holds profile names too. If the open dialog shows no field for a
path, a `focus-go-to-folder.txt` lists which kinds of elements had the keyboard,
without their names.

`--live-rehearsal [/absolute/private/folder]` runs the same checks against a
stand-in app that it starts and ends itself: the production popover and main
window in a real menu bar item, with a scripted engine and helper. Its stores
and control socket are in a temporary folder. It does not use the installed app,
its profiles, the Keychain, the helper or any network, but it opens windows and
needs the same permissions and an untouched Mac. Only the rehearsal
drags a server to another place: nothing can promise where a drag ends once
another window gets in the way.

If the icon is not visible, a line on standard error says where it is
(`icon-place`).

`--live-reopen` starts such a stand-in as an app bundle of its own
(`io.github.vtmocanu.zeo-vpn-bar.rehearsal`; macOS may keep a preferences file
with that name), closes its window, sees it stay gone for two seconds, opens the running app once more
with `/usr/bin/open`, and expects the window in front and no second process at
the end. If the stand-in started without a window, it is first opened again as
it is (`window-open-first`); if no window comes, that is a failure of its own, and
one click on the popover's button gets the window for the rest. Then it puts the
window in the Dock and opens the app again (`window-from-dock`), and last it opens
the app in the background (`open -g`, `window-open-in-background`): the window has
to come, and the app that was in front before the run has to stay in front.
`--live-reopen --app PATH` does the first two on the installed app, while no VPN is on.
It does not use `open`, which would start the app if it had just ended: it sends the
running process the event that macOS sends, and does not send it where macOS would first
ask for a permission (`open-event-not-allowed`, blocked). It expects the window back, but
does not judge whether it is in front. At the end the window must be open or closed as it
was, and every VPN as it was; otherwise the run ends with `2`.

`--sign-in-check` is for sign-in inside the popover (PRD #45), which the app does
not offer until this check has passed. It starts two programs of its own: a
stand-in with the production popover and window, where one invented profile waits
for two secrets, and another app with a window and a menu bar item. It types into
the prompt and closes the popover by Escape, its own icon, another menu bar icon,
another app's window, the app's own window and hiding the app; it also covers the
popover, which may then stay on screen. Each time, in the same turn as the system's signal, no
field and no text editor may hold a character, and the Connect button of the
emptied prompt, pressed then, must be refused. The next opening must show the same
prompt at once, empty and with the cursor. At the end Return must send both answers
once. `--sign-in-check person` checks another app coming to the front, by Command-Tab,
which a person presses when the terminal asks for it, and Mission Control. Somebody must be there for that one: if
the check does not recognise it on this macOS, it does not touch it again, says so,
and ends with `2`. `--sign-in-check away` runs Command-Tab while nobody is there: it sends
the keys itself, after its own other app was used last, and ends if macOS goes to
another app instead. `--sign-in-check mission` opens Mission Control while nobody is
there, first without the popover and then over the prompt, and closes it with Escape.
Nobody may use the Mac during that run. If the Dock does not show its own element for
Mission Control, or after any input that is not the check's, it sends nothing more, says
that Mission Control may be open, and ends with `2`. `--sign-in-check question` runs the ways of the first command on a question
of the server, where also opening, leaving and using a list of choices must keep the
prompt and what is typed, and Return must send nothing. All need Accessibility, an untouched Mac and a visible menu
bar icon, and use the exit statuses above. Neither touches the installed app, the
Keychain, the helper or a network.

`--examples-check [FOLDER]` starts two stand-ins with the
demo mode's invented VPNs and checks. In one without a VPN it opens a check form above
the sheet with the checks, types a host, and presses ⌘Q: the question must appear once,
in the form; Escape and Return must keep the form with its text and the cursor, a second
⌘Q must not count as an answer, and Quit must quit once (the stand-in only says so). In
the other it shows and hides a VPN in the popover, follows the line about shared
addresses to the page and turns the line off, and follows the line about a failed check,
deletes that check, and expects the icon's text to change with it. Whether the badge
itself can be seen on the icon is for a person to judge from the two pictures in FOLDER,
which must be private and need Screen Recording. It ends with the exit statuses above.

`--key-approval-check [FOLDER]` is for the two questions about a server's key (PRD #118).
Its stand-in has one invented profile and an invented server, whose certificate the check
changes while it runs; nothing opens a connection. It never uses the pointer: the stand-in
opens its window itself, and keys and presses go to that program only. For a new profile without a pin it
expects the warning about a certificate that macOS does not trust, and an approval that
stays switched off until the box is ticked. Return and Escape must close the question and
store nothing, also with the box ticked, and leave the editor with its text. An approval
stores the profile. For a changed key it lets the profile's sign-in be refused, opens the
review, and expects no approval for a key that macOS does not trust. With a trusted one
Return and Escape must keep the saved pin, and the approval must replace it and ask for the
saved password again. FOLDER is for three pictures, as above. That a real server's
certificate leads to these answers is for the unit and integration tests, which use a local
gateway. It ends with the exit statuses above.

Not covered on the installed app: importing a certificate, dragging a server, ⌘Q, ⌘O, tab order, many
profiles, Enter, reconnecting, a credential that could not be saved, which letter the icon shows
and its frame, the question before quitting, the setup page, and cleanup owed.

## Unattended live sessions

One command checks a reviewed build on this Mac with a single sudo password:
it runs the root lanes, installs the reviewed app and its helper, runs the
unattended checks against the local fixture gateways, and verifies that the
host is back to its baseline. The runner is `Scripts/run-live-session`; its
root half is a broker that runs only the steps of a manifest you see before
the password.

### Before a session

- Check out the reviewed commit with a clean worktree. The runner refuses
  when `HEAD` is not `ZEOVPN_LIVE_SHA` or the worktree has changes.
- Build the frozen app for that commit with a fresh run name (see
  `docs/live-helper-verification.md`):

  ```sh
  export ZEOVPN_LIVE_SHA="$(git rev-parse HEAD)"
  export ZEOVPN_LIVE_RUN=first
  task app:build-live
  ```

- For the checks (`ZEOVPN_SESSION_PHASES=all`), run the
  [fixture setup](#one-time-setup) once, so both fixture profiles exist with
  their passwords saved.
- Disconnect every VPN and turn off any proxy or firewall filter. Before the
  password, the runner refuses a running `openconnect` or `openvpn`, a
  checkout that is not the reviewed commit, leftover app staging from an
  earlier run, less than 2 GiB free, a locked screen, or no foreground
  terminal. After the password, the broker's quiescence check runs before any
  root lane and fails closed: an enabled content filter or DNS proxy, an
  enabled VPN or app proxy that is on demand or not proven idle, a tunnel
  interface with an address, a known agent process, or anything listening on
  local port 53 stops the session. An installed network extension with no
  enabled configuration does not. A firewall filter you trust can be
  allowlisted in `~/.config/zeo-vpn-bar/session-quiescence.json` (mode 0600
  or 0644):
  `{"filters": [{"bundle": "<bundle ID>", "team": "<team ID>"}], "agents": []}`.
  The check repeats before the app baseline and with the final snapshot.
- The runner keeps the Mac awake while it runs.
- Run it from a foreground terminal, as yourself, not with sudo.

### Running one

```sh
export ZEOVPN_SESSION_RUN=s1        # a new name for this session's evidence
export ZEOVPN_SESSION_PHASES=all    # or root,helper (the default): no fixture checks
task live:session
```

The runner prints the manifest (each file it stages for root, with its size
and SHA-256), then sudo asks for your password once. After that it needs you
only if macOS asks to allow the helper (Login Items): it waits up to 15
minutes for that approval. Nothing else needs a click: the runner never
answers a sign-in prompt, it only watches B reach its challenge and then
cancels that attempt or quits the app.

It replaces `/Applications/ZeoVPNBar.app` with the reviewed build (the old
one is kept until the new one is in place) and leaves the reviewed app and
its helper installed. Restoration is checked against two baselines: the root
lanes against the host before them, and the app checks against the host with
the helper installed and ready.

`--phases root,helper` runs preflight, the root lanes, the app and helper
install, and the final comparison with the baseline. `--phases all` adds the
fixture phase: it starts the fixture gateways from a verified private copy,
revalidates both fixture profiles, and runs the checks:

| Check | What passes |
|---|---|
| A: connects with no input | Connected with no prompt, with a new utun of its own carrying its host route and the `/24` that the fixture sends; disconnected by its attempt, none left |
| B: needs input, cancelled | Waits for the one-time code with the needs-input notice; cancelling that attempt ends it as `userCancelled` |
| Two at once | A connected while B waits; both end clean |
| Quit while waiting | A guarded quit while B waits: the connect exits 75 and `logs --follow` exits 0; after a relaunch B is disconnected, nothing owed |
| Leases | A fresh read shows the helper ready with no lease and every profile settled |

The checks require the tunnel's own host route and the `/24` that the fixture
sends, both on that `utun`, and nothing else inside that network.

The runner only ever ends attempts it started, and only by their attempt ID.
If it finds a fixture profile active with an attempt that is not its own, a
guarded quit it cannot confirm, cleanup still owed, or helper leases it
cannot verify as zero, it stops with exit 9 and keeps the evidence. After an
unconfirmed or refused guarded quit, or an attempt that is not its own, it
sends no further disconnect; it only reads the status to record whether the
profiles settled.

### Real gateways (optional)

`--real-gateways` (with `--phases all`) adds one manual step after the
fixture checks, and only when their teardown, the leases check and the
fixture stop all passed. List your own profiles' IDs in
`~/.config/zeo-vpn-bar/session-real-gateways.json` (mode 0600, at most
4 KiB): `{"profiles": ["<profile ID>", ...]}`, one to eight, never a fixture
profile. Run the runner directly, with the same environment:

```sh
Scripts/run-live-session --phases all --real-gateways
```

For each profile it prints "approve the push on your phone or answer the app
if asked" and waits up to 180 seconds, then ends the attempt and checks that
the profile is idle with no helper lease before the next one. These items
are `INFO`: their connect and disconnect exit statuses never change the
session's exit status. A gateway the runner cannot settle (an attempt that is
not its own, a profile left active, a lease left) still stops the session
with exit 9.

### Scoped-DNS fixture case (optional)

`--dns-fixture` (or `ZEOVPN_LIVE_DNS_FIXTURE=1`, with `--phases all`, never
with `--real-gateways`) runs the fixture checks against a fixture the broker
starts as you, from its staged copy, and publishes the fixture's resolvers
for the two fixture profiles only. The runner verifies the live app before the
password. The fixture state directory and
both profile IDs from `Scripts/setup-live-fixtures` are written into the
manifest and shown with its digest before the password.

```sh
Scripts/run-live-session --phases all --dns-fixture
```

Around the broker's fixture steps the runner checks:

- Before the fixture starts and before activation: a fresh read with the
  helper ready, no lease, every profile settled, and no fixture domain or
  server in either `scutil --dns` section.
- After the fixture starts: both profiles match their slots and the pins the
  broker's fixture reported; otherwise nothing is activated (exit 1).
- During the checks: with A connected, exactly one resolver in the ordinary
  `scutil --dns` section with A's domain and server only, on the default
  port and bound to no interface, nothing in the scoped section, and A's
  `/31` guard on `lo0`. Then a delivery check: `dscacheutil` looks up a
  fresh `n<16 hex>.a.fixture.test` name, which must answer A's fixed
  documentation address only, and A's fixture must report receiving that
  exact name (its receipt), all within one 30-second deadline. B, which
  only waits for its challenge, publishes nothing and is never queried (B
  publication and delivery are not exercised unattended). Cancelling B
  leaves A's resolver, and A still resolves a fresh name; after A
  disconnects both are gone. At each check point the aggregate helper lease
  count must lie between the connected and the active fixture profiles,
  with every other profile settled.
- Every receipt up to the fixture stop must be for a name the runner asked,
  from the slot it asked: an unknown or wrong-slot receipt fails "fixture
  query delivery", even after its lookup passed. Delivery shows the query
  reached the fixture through the published resolver; it does not show that
  a fallback to ordinary DNS was impossible.
- Before the withdrawal and again after it, before the fixture stops: the
  same quiet read as before the start. A miss ends the session with exit 9
  and the evidence kept (`dns-unconfirmed`, `dns-unconfirmed-after-revoke`).
- The broker's fixture events must arrive numbered 1, 2, … without a gap,
  and the fixture stop's count must equal the last one seen; a lost fixture
  is exit 9 (`fixture-lost`).

#### Supervised two-profile run

`--dns-supervised` (only with `--dns-fixture`, and only from a terminal)
changes one check, `check two at once`: instead of cancelling B, it waits
for a person to answer B's challenge. That is the one step that needs a
person: the challenge can only be answered in the app, never from the
command line. Check A, check B (cancelled) and the guarded quit are
unchanged.

```sh
Scripts/run-live-session --phases all --dns-fixture --dns-supervised
```

- A connects; B's tracked connect waits for its challenge, with A's
  resolver published alone. The runner then prints one instruction: answer
  fixture profile B's challenge in the app with `fixture-code` (the
  fixture's public test value). Nothing is typed in the terminal.
- One deadline covers the wait through B's exit: 5 minutes, cut short so
  10 minutes remain before the activation record expires and before the
  broker's 2-hour fixture-check window ends. It is checked again before
  the prompt; with under a second left, the check fails and the person is
  never asked. A result read, or an exit, at or after the deadline does not
  count.
- Only B's own tracked connect counts: its reached result for its own
  attempt token with B connected, then exit 0. A cancel in the app fails
  the check. A result for another attempt is exit 9 at once, and nothing
  more is sent to the app.
- With both connected: exactly A's and B's resolvers in the ordinary
  section (nothing scoped), both `/31` guards on `lo0`, two helper leases,
  then a fresh name through each, answered with its slot's documentation
  address and received by that slot's fixture.
- Disconnecting B leaves A's resolver and guard exactly, and A still
  resolves a fresh name; then A disconnects and nothing is left. The run
  needs four lookups in all: A alone in check A, A and B with both
  connected, and A after B's disconnect.

### Results

| Exit | Meaning |
|---|---|
| `0` | Every item that ran passed (skips by design are listed and do not count) |
| `1` | An item failed |
| `3` | Partial: an item was inconclusive, a lane could not run, or the helper approval was not answered |
| `9` | Stopped: preflight refused, a safety stop in the root lanes, or something the runner could not verify or end; the evidence is kept |

A malformed command line (a missing or invalid `--sha`, `--run` or
`--app-run`, an unknown `--phases`, `--real-gateways` without `--phases all`)
exits `2` before anything runs; that is a usage error, not a grade.

### Evidence

Each session writes a private folder (mode 0700),
`~/Library/Application Support/io.github.vtmocanu.zeo-vpn-bar/live-sessions/<run>-<UTC time>/`:

| File | Holds |
|---|---|
| `summary.txt` | Every item with its grade and detail, the stop reason, the recovery details of a safety stop, notes and the exit status |
| `summary.json` | The items, the stop reason, the exit status and any secret-like hits, for scripts |
| `summary-share.txt` | The same summary with secret-like patterns redacted: the one to share |
| `manifest.json`, `manifest.sha256` | What the broker was allowed to run, and its digest as shown before the password |
| `original-state.json` | The app and helper state before the session |
| `app-replacement.json` | Each step of replacing the installed app, so an interrupted replacement can be recovered |
| `calls.json`, `calls/` | Every external command with its exit status, duration and bounded output |
| `broker-events.jsonl`, `broker-stderr.log` | The broker's step events and its error output |
| `gateway-fixture.jsonl`, `gateway-fixture.err` | The fixture gateways' ready, event and stop lines, and their error output |
| `real-gateways.json` | With `--real-gateways` only: each gateway's ID, exit statuses and ownership verdict |

Other profiles stay out of it: saved `status` answers keep whole only the
fixture profiles, by their revalidated IDs (any other profile keeps its ID
and state token; before the IDs are verified, none is kept whole), `logs
--follow` keeps only its exit status, and the real-gateway step records its
commands without arguments or output. The evidence is scanned for
secret-like patterns before the summary is written, and any hit is listed in
`summary.txt`.

Measured so far: the runner's stub tests (`task test:live-session-runner`).
PRD #20's live acceptance of `--phases all` has not been run yet.
