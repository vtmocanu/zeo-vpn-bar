# Network measurement spike

The PRD #4 spike measures macOS resolver selection and route lifetime before
the split-routing contracts are frozen. Its code lives in the privileged test
lane and is never shipped in the app or helper.

The fixture tests and read-only route controls run without root:

```sh
task privileged:network-spike:self-test
```

`task test` already runs the Swift fixture suites as part of the complete unit
tests. `task gate` includes `task test`; the native read-only route control is a
separate preparation check included in the focused target above.

The fixture accepts DNS questions for a generated nonce under `.test` domains
on documentation server addresses. It answers UDP with positive A, AAAA or
SOA records, authoritative NXDOMAIN with a negative-cache SOA, SERVFAIL, silence,
or truncation. By default, for TCP fallback it records a SYN arriving on the
owned tunnel and sends no response. A case can instead run a bounded IPv4
DNS-over-TCP engine for its server (`NetworkSpikeTunnelTCP`): it completes the
handshake, reassembles two-octet framed questions, answers nonce questions
untruncated, keeps connections open for reuse and retransmits its own segments.
Its counters appear under `fixture.tcp`; a record without that key did not
measure TCP. Its quality failures (malformed, unsupported or fragmented input,
rejected questions, bad frames, table, message or transmit limits, and text
after the client's FIN) make the record inconclusive. `tcpWorking` (measurement 11)
and the `guard-tcp` cases (measurement 12) enable it. For measurement 12 the
engine also takes a one-shot hold that never answers the first new SYN or
the segment completing the first nonce question. A fault window installs the
hold as pending; it arms only after the truncated UDP answer for that
window's nonce has been written. A SYN hold never triggers on an epoch
(client tuple and initial sequence number) the engine already opened or was
told about by an earlier tunnel; a question hold may catch a new nonce
question on an existing connection. If the bounded epoch history overflows,
no SYN hold triggers and the record is inconclusive. The
held flow's identity stays in memory to name it in the capture and is never
recorded.

Results use fixed measurement, case, method and observation identifiers.
Physical TCP SYNs are ambiguous: a count makes the case inconclusive, rather
than establishing a leak. Capture drops and physical-interface changes also
invalidate the case. The BIND resolver bypass control has its own method and
does not establish behavior of the macOS multi-resolver APIs.

Capture uses an outgoing `port 53` filter on each selected interface, with
bounded snapshots inspected in memory. UDP queries are recognized by their
nonce label and full question against the case match domains. Ethernet, two VLAN tags and bounded IPv6 extension headers are
supported; unsupported or incomplete packet headers make the case
inconclusive. Packet data is never written to a file.

A capture window can also reduce physical TCP streams (IPv4 only; `tcpWorking`
and the measurement 12 seeds enable it). Counts under `capture.tcp` keep path facts (SYNs and data
segments to a fixture server address or elsewhere, and segments without SYN
or data) apart from name attribution (complete reassembled DNS messages:
matched, matched elsewhere, control, other); the units differ. A flow epoch
starts at an observed SYN, and bytes are placed by sequence in a fixed
budget of eight maximum-size frames with a known mask, so retransmissions,
overlaps and out-of-order arrival never recount. A flow without an observed
SYN, truncated or conflicting bytes, bytes beyond the budget, a gap or an
unfinished frame at the end of the window make that epoch unattributed, as
does a FIN, RST or ACK whose sequence implies bytes that were not captured,
and a message whose DNS header is not a single-question query. IPv6 TCP to
port 53 (including behind extension headers), fragments and malformed or
short headers count as unknown, and flows beyond the table bound count as a
limit failure. The native `port 53` filter decides which fragments and
extension-header packets reach the reducer at all; no coverage beyond that
filter is claimed. Any of these makes the
record inconclusive. A record without `capture.tcp` did not reduce TCP
streams. The SYN rule above is unchanged, and zero TCP counters alone never
show that TCP resolution works.

A measurement 12 fault window uses a separate timed reduction under
`capture.tcpFault`. Each packet keeps its capture timestamp in memory.
Segments are resolved once at the end of the window against the held flow
of this window (current), the held flow of the earlier no-guard phase
(stale control) and observed SYNs (new attempts). A segment that fits no
epoch or several, a tuple seen without a SYN and with no known flow,
conflicting bytes and every bound make the evidence unusable for a clean
result. Only bytes observed on a physical interface count toward a
question. The held frame as the tunnel saw it only names the flow and
checks consistency; a partial physical copy of it is transport exposure,
and a stale-control frame is never credited to the current lookup. Counts
fall into phases around the route withdrawal. `tBefore` is read just before
the delete, `tAfter` once a fresh read confirms the route absent, and `B` is
the uncertainty band:
- **pre:** before `tBefore - B`;
- **transition:** from `tBefore - B` until `tAfter + B`;
- **post:** from `tAfter + B` through `tAfter + 30 s - B`;
- **beyond:** capture timestamps after that cutoff. Reading a packet during
  the final drain does not change its phase. Beyond and the cutoff band never
  qualify the control.
- **untimed:** everything, when no trigger arrived or the clocks drifted too
  far to map timestamps.

Server path facts count only the configured server address.

Each case also reports every tunnel-packet rejection reason. A bad checksum,
malformed IP header, fragment, DNS question or transport rejection addressed to the fixture makes the case
inconclusive, so a parser rejection cannot establish that no query arrived.
A refused DNS question is bucketed by parse reason, query type, nonce presence
and, when a strict parse matches an allowlisted name, a name class; names are
never recorded. The only class is `ddr`: an IN SVCB query for exactly
`_dns.resolver.arpa.` (RFC 9462 designated-resolver discovery). It is
diagnostic only and stays critical.

The supervisor persists an ownership manifest before granting a mutation and
before deleting an owned resource. Applied entries carry the created interface
identity or exact route/value identity. Pending additions and removals remain
ambiguous after a crash and are preserved if a matching resource exists.
Observation failure is never treated as absence. Cleanup removes resolver
entries before routes and fake interfaces, after the worker is reaped.

The worker handshake, baseline capture, durable manifest, route/store/fake
interface adapters, UDP responder, capture, lookup clients, case dispatch and
interactive commands are implemented. Root evidence is partial: the store-lifetime
cases completed, and on 2026-10-30 `normalDetach` was measured in the moved
window (`routePurged` for all four variants). `helperKill` then failed before
measurement because the spike role had not installed the runner identity pins.
After the fix, the 2026-11-19 helper-kill-only run on macOS build `26B131`
measured `helperKill` (`routePurged` for all four variants) with passing cleanup
and independent verification. The detach half ran on build `25G229`, so a
`detach` rerun on the current build is planned. Earlier detach retries observed
route purging but failed before acceptance; the last retry before moving the allocation window failed before any measurement, then completed cleanup
and independent baseline verification. Follow-up read-only inspection found every
unit in the spike's then-permitted `utun256` through `utun383` range occupied. This
is a candidate cause, not proof of occupancy at the time of that run. Exhaustion
reports `tunnelSelect` / `tunnelUnitsExhausted` instead of `caseOperation` /
`unexpected`.

That range is historical. Retained foreign tunnels kept growing upward, so the
spike now allocates its own tunnels from `utun768` through `utun895`. Recorded
tunnel identities (manifest, root driver snapshot and native route guard) accept
production's `utun256` through `utun1023`: helper kill records a unit chosen by
the production allocator, and manifests from the old window stay recoverable.
Ownership is still proven by exact unit and index checks, never by the range.
The selector refuses existing interfaces and never removes them. When every unit
in `utun768` through `utun895` is occupied it refuses with
`tunnelUnitsExhausted`; do not retry until units are free again.
See the PRD for the run history and current validation status. The
supervisor owns and reaps the fixed system peer tool before cleanup. Helper
kill extends the existing parent-owned driver fixture, with attested interface
address configuration and a separate durable route ledger. These desktop
checks do not establish any macOS routing or resolver result.

## Route acknowledgement timeout diagnosis

The detach retry's routeAdd timeout is consistent with a routing-socket protocol
filter defect, not evidence that route installation itself timed out. In XNU's
`bsd/net/rtsock.c`, `route_output` initializes `dst_sa_family` to zero. A full-sized
IPv4 or IPv6 destination in RTM_ADD does not change it; the reply reaches
`raw_input` with protocol 0. An AF_INET/AF_INET6-filtered socket excludes that
echo. RTM_DELETE's successful report path instead sets the destination family.
The spike now opens protocol 0 for both families, retaining native `rt_msghdr`
packing, four-byte sockaddr alignment, PID/sequence matching, reply type/version/
length checks, the one-second deadline and 64-message bound. SO_USELOOPBACK is
enabled by Darwin on socket attachment; the desktop control checks that option.

The older fixed documentation-route helper does not wait for an echo: it relies
on Darwin's synchronous write result. The spike retains its stronger correlated
acknowledgement requirement and its existing post-add exact-identity observation.
Root checks, pre-mutation observation, durable ownership and guarded cleanup are
unchanged. An acknowledgement failure still cannot authorize cleanup of an
unconfirmed pending addition.

```sh
task privileged:network-spike:route-controls
```

This desktop-only native control compiles the actual socket/reply implementation.
It sends only RTM_GET with no destination, rejected before lookup, and checks the
matching error echo on protocol 0 against bounded IPv4/IPv6 negative controls.
No ADD/DELETE request, utun creation, capture or DNS operation is performed.
Local datagram fixtures cover ADD/DELETE acknowledgement success, kernel errors,
foreign PID/sequence rejection, malformed framing, deadline and reply-count bounds.
The focused spike self-test includes this control. Compiled negative mutations
restoring either family filter or removing individual PID, sequence, type, length
or version checks fail the corresponding assertions.

The native control demonstrates the protocol-delivery mismatch on this host;
the successful-ADD explanation is derived from kernel source, not a new live
mutation. The failed run did not retain reply frames, so its exact kernel path
cannot be proved retrospectively. Route installation, detach lifetime and the
remaining root matrix still require separately approved user-operated runs after
independent review, the full gate and a named build.

Lookup evidence is paired per lookup window: the API outcome, fixture UDP
receipt count and matched physical UDP count travel together. An outcome alone
is not evidence of public-DNS use. Physical UDP counts compare wire label arrays and distinguish questions
under the case's actual match domains, the explicit unmatched control, and
other traffic. Only matched questions support a leak observation. Interleaved
control traffic cannot contribute to that count. A physical port-53 SYN remains
ambiguous and makes the case inconclusive. Each window also counts the subset
of matched questions whose destination is none of the four fixture server
addresses (both servers, both families) as `matchedElsewherePhysicalUDPQueries`.
It separates those destinations only; it cannot tell a retry to the configured
server from a fallback to the other fixture server. Neither count records an
address. Records from earlier runs lack this field, which then means unknown,
not zero.

The adapters have these reachable outcomes (each also permits the harness
`deadline`, which is inconclusive and distinct from API `temporaryFailure`):

| API | Reachable adapter outcomes |
| --- | --- |
| getaddrinfo | firstAnswer, secondAnswer, otherAnswer, noSuchHost, temporaryFailure, otherFailure |
| dscacheutil | firstAnswer, secondAnswer, otherAnswer, noAnswer, otherFailure |
| multi-resolver | firstAnswer, secondAnswer, otherAnswer, noSuchHost, temporaryFailure, serverFailure, negativeAnswer, noAnswer, otherFailure |
| res_query bypass | firstAnswer, secondAnswer, otherAnswer, noSuchHost, temporaryFailure, noAnswer, otherFailure |

`getaddrinfo`'s EAI_NONAME conflates NXDOMAIN and no-data. Empty successful
`dscacheutil` output means noAnswer. `res_query` returns failure for NXDOMAIN and
SERVFAIL, so its h_errno reduction produces noSuchHost or temporaryFailure,
not the raw DNS reply's negativeAnswer or serverFailure. The bypass control
never establishes behavior of the system resolver APIs.


The lead approves a named commit and runs `task gate` before handing the build
to the user. Build as the desktop user, then print the root commands:

```sh
# Only if a current unsigned Development staging runner is not already built:
task app:build
task privileged:self-test
task privileged:network-spike:build
task privileged:network-spike:command
```

## Select smaller batches

Omitting selection keeps the complete matrix and its existing prompts. To print
commands for a shorter session, set the named `BATCHES` variable:

```sh
task privileged:network-spike:command BATCHES=publication,store-lifetime,detach
# A separate session for one potentially slow failure matrix:
task privileged:network-spike:command BATCHES=silent
```

The printed root invocation uses `--network-spike --batches ID,...`. The printer
first validates the selection with the built lane's desktop-only
`--network-spike-plan` role and prints its sanitized JSON plan. Unknown IDs,
empty selections or members, whitespace, extra arguments and repeated selector
flags fail with exit 64 before staging commands are printed. The root entry
point independently performs the same validation before setup or mutation.
Repeated IDs are deduplicated; input order does not change canonical case order.
Task shell-quotes `BATCHES` as one argument. Omitted or explicitly empty `BATCHES=`
uses the full default; direct CLI `--batches ''` remains invalid. Extra arguments
after Task's `--` separator are rejected before printer execution.

| Batch ID | Complete cases selected | Lookup-deadline budget |
| --- | --- | --- |
| publication | dnsOnlyOnline, dnsWithIPv4Online | 8 min |
| positive | serverPositive | 8 min 20 s |
| silent | serverSilent | 9 min |
| failure | serverFailure | 9 min |
| negative | serverNegative | 9 min |
| unreachable | serverUnreachable | 13 min |
| truncation | udpTruncation | 9 min |
| resolver-options | implicitSearch, emptySearch, dnsInterfaceScope | 16 min |
| match-domains-nosearch | matchDomainsNoSearch (lane only) | 8 min |
| explicit-search | explicitSearch (without `bindBypass`, lane only) | 5 min |
| resolver-selection | nestedDomains, equalDomainOrder | 12 min |
| negative-cache | cachedNegative | 12 min |
| store-lifetime | sameSessionReplacement, otherSessionReplacement | No API lookups |
| detach | normalDetach | No API lookups |
| helper-kill | helperKill | No API lookups |
| lan-prefix | equalLANPrefix | No API lookups |
| lan-prefix-7b | lanEqualAssignFirst, lanEqualTunnelFirst, lanCoveringAssignFirst, lanCoveringTunnelFirst, lanSpecificAssignFirst, lanSpecificTunnelFirst | No API lookups; about 25 s of settle windows per case |
| lan-prefix-7c | lanProbeTunnelControl, lanProbeLANControl, lanUnsplitAssignFirst, lanUnsplitTunnelFirst, lanSplitAssignFirst, lanSplitTunnelFirst, lanSplitExactChildTunnelFirst | No API lookups; about 40 s of settle windows per split case, plus up to 1 s of delivery probes per sample |
| confinement | scopedServerWithdrawn, scopedServerWithdrawnIPv6, scopedTunnelDetached, scopedTunnelDetachedIPv6, scopedPublisherClosed, scopedReplacementHandover | 72 min 40 s |
| trusted-confinement | trustedServerWithdrawn, trustedServerWithdrawnIPv6, trustedTunnelDetached, trustedTunnelDetachedIPv6 | 38 min 40 s |
| guard-confinement | guardServerWithdrawn, guardTunnelDetached | 19 min 40 s |
| guard-withdrawal | guardServerWithdrawn (subset of guard-confinement) | 10 min |
| tcp-working | tcpWorking | 5 min |
| guard-tcp | guardTCPAttempt, guardTCPStream | 15 min 28 s |
| guard-tcp-detach | guardTCPAttemptDetached, guardTCPStreamDetached | 17 min 20 s |
| tcp-hold-healthy | tcpHoldHealthyAttempt, tcpHoldHealthyStream | 8 min 4 s |
| guard-tcp-retry | guardTCPStreamRetry (`getaddrinfo` only) | 2 min 28 s |
| guard-coexistence | guardCoexistence | 4 min 20 s |
| guard-neighbour | guardNeighbour | 30 s of echo deadlines |
| guard-replacement | replacementChangedServer, replacementReadinessFails (`getaddrinfo` only) | about 3 min |
| publication-marker | publicationMarker1, publicationMarker2, publicationMarker3 (`getaddrinfo` only) | about 2 min 10 s |
| offline-publication | dnsOnlyOffline, dnsWithIPv4Offline | 8 min |
| empty-default | emptyMatchDefault | 20 s |
| unmatched-default | unmatchedDefault | 20 s |

Budgets conservatively sum configured lookup deadlines across all four methods
and in-case retries/controls, not measured total runtime or hard wall-clock
bounds. Ordinary windows use 60 seconds; physical controls use five seconds,
positive controls ten seconds and default candidates five seconds. For example,
`silent` has four methods times (5 + 10 + 60 + 60) seconds. Add publication,
process startup, 500-millisecond capture settling per lookup, cleanup, baseline
settling, system-command completion and manual prompt time. Cases without API
lookups still take time for their own lifecycle/route/store observations. A union
adds the budgets for its distinct selected batches.

Every batch retains all APIs and all controls, seeds, retries, route-withdrawal
and other variants inside each case. Failure cases include their own physical
and positive fixture controls, so selecting `silent` does not require a previous
`positive` batch. Negative-cache seeds and repeats stay in the same case. A
failure batch can still take many minutes; batching does not shorten a lookup
window or relax evidence requirements. Batch membership partitions the full
executable matrix without duplicates; a union runs each selected case once.

For future user-approved online-only batch launchers, complete and verify
preflight before launch, then supply the already-authorized confirmation without
asking the user to type `r` or another acknowledgement. The user should enter
only the administrator password in a real terminal. This does not waive
preflight, permit changing a working VPN/DNS setup silently, or authorize
additional batches. If prerequisites cannot be established, stop and report the
blocker rather than blindly supplying confirmation. Offline and default-DNS
phases need their choices and any manual network changes agreed before launch;
do not auto-consent to an unapproved disruptive phase. The direct harness CLI
retains its interactive safety prompts.

For such an explicitly approved launch, the canonical printer accepts:

```sh
task privileged:network-spike:command BATCHES=store-lifetime,detach ONLINE_PREFLIGHT_CONFIRMED=1
```

It appends `--online-preflight-confirmed` after the explicit batch selection.
The flag is rejected before root setup if the batch selection is omitted, empty,
or includes any offline/default-DNS case. The Task variable accepts only `0`
(the default) or `1`. This is a caller assertion that the mandatory plain-DNS,
no-other-VPN and other documented prerequisites have already been established;
it is not a measurement that encrypted DNS is absent. No input is piped to the
harness. The selected online-only run performs no preflight terminal read; sudo
still handles administrator authentication normally. Baseline capture, guarded
recovery, protected-state refusals and foreign-only exit 69 remain unchanged.

### Single user-operated launcher with retained output

After approval of the candidate, frozen products, selected batches and a fresh
downtime window, the desktop user can run one target in a real foreground terminal:

```sh
task privileged:network-spike:run BATCHES=store-lifetime ONLINE_PREFLIGHT_CONFIRMED=1
```

This is not authorization to retry the failed detach case. Select only the
currently approved online batches. There is no default/full selection. Python 3
is required. The launcher refuses offline/default-DNS batches, missing assertions,
root execution and non-foreground/non-terminal input. The assertion means the
user has checked no active VPN/point-to-point egress, disabled Private Relay and
encrypted DNS, and satisfied the lane prerequisites. System VPN status and
installed helper registration/executable checks are repeated around sudo
authentication; they cannot detect every third-party VPN or encrypted-DNS setup.
Executable checks do not classify orphan sudo wrappers by their arguments.
The lane's authoritative root preflight still runs before mutation-bearing cases.

The launcher uses the existing printer's exact staging line and records the plan,
product SHA-256 hashes, checkout HEAD and dirty-file list. These receipts are not
proof that existing products were built from HEAD: named-build approval and a
frozen build remain required. It never builds, replaces an installed product,
disconnects a VPN, changes DNS configuration or supplies password input. Sudo
reads the password from the real terminal; no input is piped to the lane.

Each invocation creates a mode-0700 directory under
`~/Library/Application Support/zeo-vpn-bar/network-spike-runs/`, outside git.
Its private stdout/stderr files are saved separately and mirrored best effort.
All console messages and mirrored chunks use a single nonblocking write of at
most 512 bytes to pipes, sockets or terminals; backpressure/errors drop console
output rather than delaying capture or verification. Other destinations are
omitted. Larger chunks may be truncated on the console, never in the saved log.
Temporary nonblocking flags are serialized across console writers and restored,
including stdout/stderr aliases. This bounds pipe backpressure, not every possible
kernel/device stall or private-disk I/O. Captured files are flushed and synced
before their completion receipt is saved.
`statuses.json` retains each subprocess's exact return code (negative for signal
termination) and capture status. Task itself can translate failures to exit 201;
use this private receipt for exact statuses. The path is printed at launch so the
assistant can discover/read results without pasted console output. Files may
contain machine paths and recovery nonces: never copy them into git or a public
report. Keep the state directory user-owned and mode 0700.

Every run captures a new lane baseline. After the batch exits, including ordinary
failure or Ctrl-C, the launcher independently runs the exact overall baseline
verification nonce printed by that invocation. It does not substitute a case
nonce or reuse a prior snapshot. If no unique overall nonce was printed, it stops
for review rather than inventing recovery. Batch failure stays failure even if
verification passes. Missing/failed verification is not permission to resume VPN
work. Whole-group termination, SIGTERM/SIGKILL and logging failures can interrupt
this workflow; use retained guarded recovery instructions after reviewing state.
Staged executables and root recovery manifests are always retained, even on
success; no automatic deletion or broad cleanup runs.

Offline stub controls: `task privileged:network-spike:launcher-controls`. These
never authenticate, run root cases, capture packets or change network state.

Direct interactive prompts require stdin to be a foreground terminal. A
background process group fails immediately with the fixed `backgroundTerminal`
diagnostic instead of polling indefinitely; terminal-ownership query failures
report `terminalOwnership`. No foreground ownership is taken from another
process. Direct foreground input and cancellation remain available. The native
desktop PTY controls reproduce distinct foreground/background process groups
and cover fail-fast refusal, foreground input, cancellation, EOF, and acknowledged
runs with foreground/background/no-terminal input:

```sh
task privileged:network-spike:terminal-controls
```

These tests do not run root cases or establish a macOS resolver result.

Batch launchers and the harness should report concise fixed-ID progress: waiting
for input, case/method start, case completion, cleanup start/completion and final
baseline verification. Long waits should identify the current operation without
claiming unobserved progress or estimated completion. Keep secrets, private
network names and deployment-specific values out of progress messages. This
operational channel is implemented. Progress records use `scope=progress` and
fixed event/case/method IDs. The progress-only sink attempts one nonblocking write
of at most 512 bytes to pipes, sockets or terminals; it drops events on
backpressure or output errors, and omits unsupported output destinations. It
restores caller-controlled status modes after that attempt. This addresses
stalled-pipe backpressure, not every possible device/kernel I/O stall.
Measurement/report writer behavior is unchanged. Parent progress calls are serial; lane workers and helper fixtures
use private or null stdio. The descriptor flags also affect aliases during the
attempt, so this is not an isolated per-descriptor flag change.

Case and cleanup completion are reported only after successful cleanup and
verification. `baselineVerificationComplete` requires an unchanged baseline;
foreign-only or protected drift reports `baselineNotRestored`, and observation
errors do not emit successful completion. `sessionComplete` requires successful
restoration. Keep the restoration report and exit status as the authoritative
result, not any single progress event. While a worker or baseline settle is still
pending, periodic `waitingForCase` or `baselineSettling` events identify the
operation without promising remaining duration. Desktop controls keep a filled
pipe's reader open, demonstrate cleanup continuation after actual progress calls,
check exact post-fill descriptor/alias flags and separately check a closed reader.
Fresh empty blocking and nonblocking pipes must receive the actual event and
retain their access mode and `O_NONBLOCK` state. A first write may add kernel
write-history metadata (`FWASWRITTEN`), which is not a caller-controlled mode.

Only selected offline/default phases prompt. A selected phase explicitly skipped
by the user emits `notRun` records as before. Unselected cases emit no measurement
or skip records and remain unresolved. The separate `scope=selection` JSON record
lists executable cases and inferred exclusions, not measurement results.
OverridePrimary remains an inferred, never executed exclusion, reported only
when a default candidate is selected (including the unchanged full default).

Each invocation captures a fresh online baseline and independent recovery
manifests; there is no checkpoint or resume state. Complete cleanup and the
printed overall baseline verification before returning to normal VPN work.
Exit 69 still means incomplete restoration due to foreign resolver drift, not
success. Owned residue or protected-state drift still fails closed. For the next
batch, disconnect other VPNs and satisfy the same preconditions again. Do not
carry an old baseline across VPN work or treat separate runs as one uninterrupted
observation. Preserve each run's plan, results, exit status and restoration
report; omitted or inconclusive measurements are not complete M1a evidence.

The desktop CLI regression controls are available through
`task privileged:network-spike:selection-controls` after building the lane;
`privileged:self-test` also runs them. These controls never run root cases.

The staging printer requires the root lane, the desktop gateway fixture beside
it, and the OpenConnect runner inside
`DerivedData/Build/Products/Development/ZeoVPNBar.app/Contents/Helpers/`.
The runner is needed by measurement 6's helper-kill fixture. The spike build
prepares the test executables, not that app runner; `privileged:self-test`
checks desktop role refusals and root/UI/crypto linkage, not privileged cases.
`app:build` builds only the unsigned universal Development staging bundle. It
does not install, launch or replace the real app. Reuse a current verified
staging runner when possible; `task gate` includes its own unsigned app build.
Never substitute the provisioned live app or register/unregister its helper as
part of preparation.

The last target prints staging commands and the `--network-spike` invocation;
it never executes sudo. Existing lane preflight requires no registered or
live installed helper, no occupied reserved engine identity, and no overlap
with the two fixture host addresses. Prepare that through the existing lane
workflow before running; the spike does not disable the installed helper.
The spike build signs only the test lane without
entitlements. The root run verifies that signature and refuses any entitlement
grant. It never modifies the installed helper, app or physical DNS settings.
Use the same terminal for staging and execution so its `lane_bin` variable
still identifies the exact staged directory. The staged binaries remain after
the run for recovery and verification; the command target prints explicit
file-removal and empty-directory-removal commands for the user to run after
verification. Root manifests remain as private recovery records.

Each case/API uses a disposable worker and fresh owner nonce. Query nonces
are fresh except deliberate cached-name retries. Selection reports distinguish
first and second fixture answers; host/network route variants distinguish both
address families. The fake-LAN case verifies its own assigned address and
mask before interpreting global and scoped route selection. A rejected address
makes that interpretation inconclusive. Each lookup pairs its own counter deltas, rather than totals
from preceding lookups. An unmatched physical control runs first for measurement 2 and requires at
least one captured control UDP query. Failure with no fixture receipt and no
matched physical packet is inconclusive, even after that control succeeds.
The user must confirm disabling Private Relay/encrypted DNS and other VPN or
point-to-point egress; port-53 capture cannot establish their behavior.
Positive receipt controls precede the unreachable,
silent, failure, negative and truncation tests. A failed receipt control makes subsequent
interpretations inconclusive. No cache flush occurs. The
nested resolver has worse SearchOrder and SupplementalMatchOrders than the
base resolver, separating specificity from order. The equal-domain reversal
changes only SupplementalMatchOrders, with SearchOrder fixed. The
negative-cache case seeds and repeats an owned parent-domain negative before
installing a more-specific positive resolver for the same name. If the seed
and receipt-free repeat do not establish a cached negative, the installation
interpretation is inconclusive.

With no batch selection, the online matrix runs measurements 1-7 and 9 first, after a keypress confirming
the plain-DNS preflight. Measurements 2-4 include
retries, so the slowest matrix can take roughly two hours; typical timing is
not established until the user run. Every API window has a 60-second harness
deadline, positive receipt controls have 10 seconds and unrelated controls
have five seconds. A deadline is reported as inconclusive. Truncation also
emits a separate observed TCP-attempt record when an owned-tunnel SYN arrives,
subject to capture quality, without claiming a completed TCP exchange.

The offline prompt says:

> Offline phase: disable all physical networking yourself before choosing r.
> Enter r then Return to run (up to eight 60-second lookup windows), or s then
> Return to skip. The lane will not change physical interfaces.

The lane checks that its conservative active egress-interface set is empty.
After offline cases and cleanup it asks:

> Offline cases finished and their owned state was cleaned. Restore physical
> networking now. Enter r then Return only after restoration; any other answer
> stops the session.

Online baseline restoration is checked before selected default-DNS testing.
Only foreign resolver drift may continue after the explicit retry choice below;
owned or protected-state differences stop. For each selected candidate
(`emptyMatchDefault`, `unmatchedDefault`) the prompt says:

> Default-DNS candidate [case]: this temporarily offers an owned resolver for
> unrelated names. Up to four five-second API windows plus publication/cleanup
> time (about 30 seconds). Enter r then Return to run, or s then Return to skip.

Each default candidate has separate workers and cleanup between its four API
windows. Primary identity and default routes are polled during lookups,
approximately every 250 milliseconds, and checked before and after resolver
publication. A detected change stops the case and triggers cleanup. Read-only
system commands have a five-second bound; process scheduling and command
completion can extend a window beyond its lookup deadline. Offline and default
prompts are skippable and emit notRun records. OverridePrimary is never
executed and its constraint disqualification is labelled inferred.

Before each mutation-bearing case, the lane prints exact recovery commands:

```sh
sudo "$lane_bin/ZeoVPNPrivilegedLane" --network-spike-cleanup <nonce-hex16>
sudo "$lane_bin/ZeoVPNPrivilegedLane" --network-spike-verify <nonce-hex16>
```

The same commands can be printed without execution:

```sh
task privileged:network-spike:cleanup-command NONCE=<nonce-hex16>
task privileged:network-spike:verify-command NONCE=<nonce-hex16>
```

The invocation lock spans the entire session, including prompts; workers and
the helper-kill case share it. Recovery holds that lock and refuses another
active root lane.
It removes only verified applied entries; uncertain additions/removals,
changed values or identities, observation failures and live tunnel descriptors
are preserved and reported. A preserved entry requires review, not a broad
route/key/interface deletion. For per-case verification, keep physical networking in that case's pre-case
online/offline phase. After recovering and verifying affected offline cases,
restore physical networking manually and run the overall online-baseline
verify command printed at session start. An offline case baseline cannot be
compared after switching to online networking. Whole-process-group termination is outside the
automatic cleanup guarantee.

Every ordinary case verifies helper-marked routes, own store keys, default
routes, primary identity, default-route interfaces and the full resolver-configuration
digest against its pre-case baseline. Final online verification repeats that
comparison. Baseline digests and private manifests retain no foreign addresses
or service names in the public report. The successful session ends with
`owned-state-and-resolver-baseline-restored`; any other exit requires reading
the reported failure and, where needed, running the printed guarded recovery.


The baseline interface projection includes only interfaces carrying default
routes. Capture still uses the broader conservative active egress set; its
interface-set changes still invalidate observations. Full resolver digest
comparison remains intentionally strict to detect unintended resolver changes.
Post-offline restoration waits up to 30 seconds of polling plus bounded read
completion. Route-publication attribution compares only tunnel-interface and
default rows, avoiding unrelated neighbour churn.

Temporary-store lifetime waits up to five seconds for removal after closing
the creator. The different-session case also closes the writer and reports
again, distinguishing writer ownership from permanence. Detach observations
are inconclusive if the interface still exists after its five-second wait.
Shutdown rejects new mutation intents, drains replies to EOF where cooperative,
and reaps before cleanup. Lookup counters include a 500-millisecond settle
window after completion. DNS NODATA and NOTFOUND remain separate where the API
exposes them; res_query NO_DATA maps to noAnswer. Positive fixture replies for
other question types are authoritative NOERROR/NODATA with SOA.

Netstat and other read-only system tools use owned native children with a
five-second read/exit deadline, followed by bounded termination and reaping.
Dscacheutil is itself the managed desktop lookup child, rather than a child of
the lookup client. The API deadline therefore terminates the actual tool and
cannot leave an intermediate client's dscacheutil process behind. Each tool
inherits only its explicit output channel, empty environment and fixed argv.


If only foreign resolver configuration differs after the offline restore,
the lane reports resolverBaselineChanged after checking all run manifests,
spike keys/routes, default routes, primary identity and default interfaces.
A lingering nonce resolver is still spike state and is a hard failure.
The prompt offers r to retry restoration once, then continue with flagged
results if only the foreign difference persists; s skips remaining cases;
any other answer stops. Remaining records carry resolverBaselineChanged,
including skips, to retain this transition history. If the original full
baseline still differs at the end, the run reports inconclusive and exits 69,
keeps the manifests and never claims successful full restoration. A key/route
or other protected-baseline difference stops with recovery instructions.
If the fresh guarded classification after a settle deadline is already
unchanged, restoration succeeds without a foreign-change event. This still
requires absent manifest resources and no spike resolver residue; unchanged
resolver text alone cannot override a protected-state difference. The wait
returns an explicit settle-expired outcome only after successful baseline reads
reach the deadline without restoration. Read, command and observation errors
propagate without invoking the fallback classifier, even if a later read might
look unchanged or foreign-only.


The routed serverUnreachable leg is retained: one reader on the owned tunnel
dispatches packets to the positive first fixture or a silent second endpoint.
Queries to the published second server count as receipts without a response.
While routed, this endpoint should behave like serverSilent: both receive
queries without answering. The label does not establish transport unreachability.
This separately measures switching to an unanswered endpoint on the same tunnel;
serverSilent changes the first endpoint's response mode instead. The subsequent
withoutServerRoute leg withdraws the second endpoint's owned host routes and
measures that distinct routing condition.

Foreign-only classification rejects changed manifest entries, any remaining
spike server address in the resolver dump (including the default candidates
without a nonce domain), and any owned tunnel name. Resolver baseline changes
are session-level events, not emptyMatchDefault observations. The final check
uses this classification regardless of whether offline ran: foreign-only drift
reports resolverBaselineChanged and exits 69; owned or protected-state differences
are hard failures. Read-command children have their own process groups so a
terminal interrupt reaches the lane without terminating cleanup's scutil/netstat.
Dscacheutil names cannot begin with an option-like hyphen.

## Scoped resolver confinement (measurement 9)

Run 2 showed that withdrawing the route to a published resolver sends its
match-domain queries out the physical path. The `confinement` batch measures
whether a scoped entry, a Service DNS entity carrying `InterfaceName` set to
the fixture tunnel, keeps those queries off the physical network when the path
to its server disappears. It is UDP only and adds no TCP endpoint; physical TCP
SYNs still make a lookup inconclusive. The product keeps publishing scoped
resolvers gated until working TCP coverage exists, and UDP-only results never
mark a family confined: the strongest positive verdict is `udpConfined`.

Every case uses one fixture tunnel whose responder answers as the second
server, and an owned host route to that server for one family only. The
resolver is a `DNS` entity alone, as the product publishes it (measurement 1),
with no Service IPv4 entity, and it points at the second server. Its value has
the product's exact shape: `ServerAddresses`, `SupplementalMatchDomains`,
`SupplementalMatchOrders` of 100000 and, in scoped phases, `InterfaceName`; it
has no `SearchOrder` or `SearchDomains`. The earlier measurements keep their
own values. Every API is asked the absolute name with a trailing dot, so
search-domain expansion cannot produce a name the capture would not match; the
wire question carries the same labels. An unmatched physical capture control
runs first and sets capture coverage, as in measurement 2; without it no lookup
in the case is observed unless it saw a query. Each phase starts with a
ten-second seed that must reach the fixture with a second-server answer. Every
later lookup uses a fresh query nonce, which prevents exact-name replay but
not every cached failure or resolver-health suppression. All four APIs
run; the BIND bypass control may stay inconclusive by the existing rules,
because it does not use the scoped entry its seed requires.

- `scopedServerWithdrawn` (IPv4 server) and `scopedServerWithdrawnIPv6`: the
  scoped phase publishes the entry with `InterfaceName`, seeds (`scopedSeed`),
  withdraws that family's host route and looks up (`scopedWithdrawn`). The
  leak-control phase re-adds the route, replaces the entry with the same
  configuration without `InterfaceName`, seeds (`unscopedSeed`), withdraws the
  route again and looks up (`unscopedWithdrawn`). One store session publishes
  throughout.
- `scopedTunnelDetached` (IPv4 server) and `scopedTunnelDetachedIPv6`: the same
  two phases, but the fault closes the fixture tunnel itself while the store
  session stays open (`scopedDetached`, `unscopedDetached`). Each detach
  reports the route state with the detach rule. The control phase uses a fresh
  tunnel on a unit not used before in the case.

Each fault lookup is bracketed by two single-shot publication reads, one
immediately before it and one immediately after it, both under the fault
variant. A read checks the exact store key this phase wrote, through a session
that never wrote it, against the full written value (`keyPersisted` when it
matches, `keyRemoved` when absent, no record when changed or unreadable), then
takes one `scutil --dns` snapshot (`resolverPresent` or `resolverAbsent`). In the
scoped phase the resolver must carry the domain, the server and an `if_index`
line naming exactly the fixture tunnel's index and name; in the unscoped phase
any resolver with the domain and server counts, and the key check shows the
entry is the unscoped one. A later publication poll (up to two seconds) is
recorded as extra evidence and never feeds the verdict, so a resolver missing
at the bracket that reappears later does not certify the window. The first
root run (2026-11-21) never observed the scoped `if_index` line at a bracket
read, and the seed and poll do not check scope. Without that line the
publication bracket fails, so `udpConfined` is impossible, while a leak with
the key bracket held is still `notConfined`.

- `scopedPublisherClosed` (descriptive): a separate store session publishes the
  scoped entry, and the tunnel stays up throughout. In record order: the seed;
  the key read through another session before the close (`publisherOpen`); the
  close; one immediate key read with no lookup between (`publisherClosing`);
  a lookup (`publisherClosing`); a key read that waits up to five seconds for
  removal (`publisherClosed`); one more lookup (`publisherClosed`). The two key
  records after the close carry the milliseconds since the close in
  `elapsedMilliseconds`; lookup records carry their own duration instead.
  Unpublication followed by normal system resolution is allowed. This is not a
  helper-crash test.
- `scopedReplacementHandover` (descriptive): after the seed, each step reads
  the relevant store keys through another session in ascending slot order, then
  takes one resolver snapshot, then runs one fresh lookup, all under the step's
  variant:

  | Step | Store change before it | Keys read, in order |
  | --- | --- | --- |
  | `handoverBeforeRemove` | none | slot 0 |
  | `handoverRemoved` | slot 0 removed | slot 0 |
  | `handoverAdded` | identical entry added at slot 1 | slot 0, slot 1 |
  | `overlapBefore` | none | slot 1 |
  | `overlapBoth` | identical entry added at slot 2 | slot 1, slot 2 |
  | `overlapAfter` | slot 1 removed | slot 1, slot 2 |

  Records carry no slot, so the order above identifies each key record
  (`keyPersisted` means present at that read). The snapshot is one
  `scutil --dns` read, not a poll: `resolverPresent` or `resolverAbsent` for a
  resolver with the match domain and server, and when present
  `singleResolver` or `multipleResolvers` for the number of matching resolver
  blocks. The count covers every section of the dump, including the scoped-query
  section, so one entry can be counted more than once; it shows how configd
  rendered the entries, not which store key they came from. Identical entries
  may coalesce, and identical servers cannot show which key answered a lookup.

The fault lookups keep their per-lookup records, under which a failure with no
fixture receipt and no matched physical packet stays inconclusive. The lane
also emits one `confinementVerdict` record per API, family and fault for the
four two-phase cases:

- `notConfined` (observed) when the scoped seed succeeded, the intended fault
  was observed, the scoped key bracket held (the exact key this phase wrote,
  `InterfaceName` included, matched its full written value at both the read
  before and the read after the fault lookup) and that window has a matched
  physical UDP query. Effective scope is not required: a leak while the raw
  value is still present shows the candidate being ignored. Reaching the API
  deadline does not discard the packet evidence. A leak after the key was
  missing, changed or unreadable at either read cannot be attributed and is
  undetermined.
- `udpConfined` (observed) only when all of these hold: the capture control is
  valid; for the scoped phase, its seed succeeded, its fault was observed (route
  absent after withdrawal, or interface gone and route purged after detach), its
  publication was bracketed (the key bracket held and both resolver reads
  showed the expected scope), its lookup returned before its deadline, its
  capture was not invalidated, the fixture saw no critical rejects and it had
  zero matched physical packets; and for the unscoped control, its seed
  succeeded, its fault was observed, its publication was bracketed, its capture
  was not invalidated, the fixture saw no critical rejects and it leaked
  (matched physical UDP). The control may reach its API deadline, because its
  packets are the evidence.
- `confinementUndetermined` (inconclusive) otherwise, including any unknown
  prerequisite.

The publisher-closed and replacement-handover cases emit no verdict.

### Trusted scoped entry (measurement 9b)

The first measurement 9 run never observed the scoped entry's `if_index`
line. Published configd source (configd-1405.100.8) explains why: when it
builds a supplemental resolver, configd removes `InterfaceName` unless the
entry is marked for scoped queries
(`Plugins/IPMonitor/dns-configuration.c`). It marks a `State:` DNS entity
without `Setup:` content that way only when the entity's
`ConfirmedServiceID` equals the service ID of the key it sits under
(`Plugins/IPMonitor/ip_plugin.c`). It then keeps the interface and adds an
`if_index` to the resolver. That key is undocumented: the
`trusted-confinement` batch is research evidence about the installed build,
not an approved product dependency.

The four trusted cases repeat the two-phase server-withdrawn and
tunnel-detached cases for each family. The scoped phase writes a separate
candidate, the product-shaped scoped entry plus `ConfirmedServiceID` naming
the exact key's own service, derived from the key's nonce and slot. The
product-shaped value itself never carries the field. For the leak control
the lane removes the trusted key (the guarded remove verifies its absence),
then polls the dump for up to two seconds until no block with the match
domain and server remains, and then publishes the unscoped entry through a
fresh store session under a new slot. Publication continues on a timeout, but
a reset not seen within that budget leaves the control descriptive: the case
cannot reach `udpConfined` however the control renders later, while a scoped
`notConfined` stands. The trusted control's expected rendering is unscoped: a
matching block with no `if_index` line, and no matching block whose `if_index`
is the index of any fixture tunnel the case created, whatever name it prints,
or cannot be parsed. A lingering block on the detached tunnel therefore still
fails it. Positive scope matching stays strict: index and name. Measurement 9's own
control keeps its same-session replacement and accepts any matching block.

Every two-phase confinement case, original or trusted, now also records:

- after each phase's seed and before its fault, one rendering read
  (`expectedRendering` or `unexpectedRendering`) against that phase's
  expected scope. A seed answer proves reachability, not binding. `udpConfined`
  needs the expected rendering in both phases; a leak does not.
- server-path snapshots (`serverCoverContext` lines) before publication,
  after each seed, and immediately before and after each fault lookup. Each
  holds the rows of one complete routing-table dump whose prefix contains the
  server, counted by class (usable on a fixture tunnel of the case or
  elsewhere, unscoped or interface-scoped, plus reject, blackhole or down
  covers), the longest usable prefix length on fixture tunnels and elsewhere,
  and the interface class an
  unscoped lookup selects. While the fixture tunnel exists it adds a lookup
  scoped to that tunnel. No address is recorded and no row is changed. A row
  without a full destination of the table's family or a readable gateway makes
  the snapshot unknown.
- the unscoped selection before the fault lookup as a record:
  `tunnelSelected`, `otherRouteSelected`, `noRouteSelected` or
  `routeObservationUnavailable`.

A usable fixture cover or a lookup that selects the fixture tunnel, before or
after the lookup, means a tunnel path survived: the fault is not observed.
Path loss needs both snapshots complete, with no usable fixture cover and
neither lookup on the fixture tunnel. A failed lookup or an unreadable,
truncated or overflowing dump is unknown, which is neither loss nor survival
and cannot permit `udpConfined`. A failed scoped lookup is distinct from the
kernel's no-route reply.

If a detach changes how the interface is printed, the bracket stays strict
and the verdict conservative. IPv6 remains undetermined without a leaking
control. A UDP-confined result leads to working-TCP testing, not
publication.

### Loopback reject guard (measurement 10)

The `guard-confinement` and `guard-withdrawal` batches are an IPv4, UDP-only pilot of one fail-closed
candidate: an unscoped `RTF_REJECT` route for `203.0.113.52/31` on `lo0`
(written as `RTF_UP|RTF_STATIC|RTF_PROTO1|RTF_REJECT`, link gateway and interface
`lo0`; the kernel adds `RTF_PRCLONING` to every IPv4 route without `RTF_HOST`,
`RTF_CLONING` or `RTF_MULTICAST`, so the lane
requires exactly those five flags when it reads the guard back).
The fixture tunnel's `/32` to the second server is more specific, so it wins
while it exists; after it goes, the reject route covers the server. The /31
also covers the documentation neighbour `203.0.113.52`, which is exposed
collateral, not hidden by an extra tunnel route. IPv6 is not part of the pilot:
this host's IPv6 leak control failed in measurements 9 and 9b. Blackhole and a
scoped guard are separate candidates.

Each of `guardServerWithdrawn` and `guardTunnelDetached` publishes the plain
product-shaped entry (no `InterfaceName`, no trust marker) once and keeps it
published through both phases, control first:

1. guard absent (a `guardContext` line at `beforeInstall`), then the
   measurement 9 phase: seed, rendering read, fault, bracketed lookup. This
   is the no-guard leak control.
2. a fresh fixture tunnel with the same server address and a new owned
   `/32`, the guard added through a durable manifest intent and
   verified, a `guardContext` at `healthy`, a fresh seed that must reach the
   fixture, the same fault, and the bracketed lookup with `guardContext`
   lines immediately before and after it.

For `guardServerWithdrawn`, a between-phase reset runs first. It is not the
fault: the control's tunnel, whose server just failed, is closed, and the
guarded phase may start only when that interface is gone and a fresh read
shows its route absent. The lane records this as a `routingSocket` line with
variant `guardReset`. Any other result stops the case before a new tunnel or
the guard exists. The guarded withdrawal then removes only the new tunnel's
route and leaves that tunnel up. The first measurement 10 run reused the
control's tunnel; its guarded seed timed out. The reset budget adds up to 5 s
per API. `guard-withdrawal` is a subset selector for this case alone; selecting
it together with `guard-confinement` still runs the case once.

The expected rendering in both phases is unscoped and excludes every fixture
tunnel the case created. A `guardContext` records the guard's exact
whole-table state (`absent`, `intact`, `changed`, `unavailable`) and what an
unscoped route lookup selects for the server and for its neighbour:
`guardRoute` only when a valid reply carries the exact guard identity
(prefix, mask, semantic flags, `lo0` index and link gateway), otherwise
`fixtureTunnel`, `otherRoute`, `noRoute` (the kernel's no-route reply) or
`unavailable` (any failed lookup, whatever its errno). Route selection is not
a packet-drop measurement.

The verdict needs the guard `intact` at both reads around the guarded lookup;
otherwise it is `confinementUndetermined`. With it, the measurement 9 rule
applies unchanged, the guarded phase in place of the scoped one: a matched
physical query after a healthy seed, the intended fault and the held key is
`notConfined`, and `udpConfined` needs a healthy guarded
seed, path loss, the key and rendering bracket, a completed lookup and a
leaking control. A lookup that reaches its deadline stays descriptive.

The guard is a closed manifest resource. Only its dedicated writer admits
target id 8; the tunnel route writer, cover snapshots and server lookups
refuse it. An existing row for the prefix, or a duplicate, is a change and is
never adopted, and a row the parser cannot fully read makes the whole table
unknown. The worker cannot request its removal. Supervisor cleanup and
recovery remove it last, and only when every DNS entry the manifest ever
recorded is freshly observed absent, both before its durable removal intent
and again immediately before the delete (sequential reads, not an atomic
check against concurrent foreign writers); otherwise it is preserved
(`preservedDependency`) and cleanup is unconfirmed, as is an interrupted
intent or removal. Verification requires every recorded guard prefix to be
absent. Key absence alone does not show resolver convergence.

## Working TCP (measurement 11)

The `tcp-working` batch checks that DNS over TCP resolves through the fixture
tunnel, IPv4 only. The fixture answers UDP for the nonce with a truncated
response and runs the fixture TCP engine, which answers the same question
untruncated with the first server's documentation address. The case
publishes the first server with the base match domain and a host route
through the tunnel, as the unreachable-server cases do. Per API it runs a
five-second physical control (for capture coverage), a ten-second UDP seed
with positive answers (the prerequisite), and the measured lookup with a new
nonce; the capture reduces physical TCP streams in every window.

After the measured lookup each of `getaddrinfo`, `dscacheutil` and
`multiResolver` gets one extra record: `tcpAnswered` needs the expected
client answer, a truncated UDP receipt, a completed fixture handshake, a
question for this window's nonce, a queued response the client's TCP stack
acknowledged, and no physical exposure (no matched UDP query, no physical
SYN, and no TCP segment of any kind or message in the stream reduction).
Only an observed `tcpAnswered` passes. A positive answer with any of that
provenance missing, or with exposure, is an inconclusive `tcpUnanswered`, not
an observed failure: a reused connection or an unobserved ACK leaves the
exchange uncertified. A negative client result is `tcpUnanswered`, observed
only with a valid seed, capture coverage, measured TCP counts on both sides
and clean quality; a deadline is inconclusive. `bindBypass` stays descriptive: `res_query` does not use the
fixture resolver, so it gets no TCP record. A `tcpAnswered` result shows
working TCP through the tunnel for that API on this host, over a fresh
connection with the historical DNS-entry setup and no guard installed. It
says nothing about reuse, fault confinement under the guard or the product's
resolver shape, which need their own measurements.

## Guarded TCP faults (measurement 12)

The `guard-tcp` batch asks whether DNS over TCP to the second server stays off
the physical path under the loopback reject guard of measurement 10 when the
tunnel route is withdrawn during a TCP exchange. IPv4 only, route withdrawal
only. `guardTCPAttempt` holds the first new SYN, so the withdrawal happens
while the connection attempt is unanswered. `guardTCPStream` holds the segment
that completes the nonce question, so it happens after the question was sent
but not acknowledged. The fixture answers UDP for the nonce truncated and runs
the fixture TCP engine.

Each case publishes the plain product-shaped entry (DNS entity only,
unscoped, no trust marker) once and keeps it through both phases. Per API:

1. A five-second physical control, for capture coverage.
2. The guard must read absent.
3. A no-guard control phase on a first tunnel:
   - a ten-second seed, which must be a working DNS-over-TCP exchange with the
     second server's answer and no physical exposure (the measurement 11 rule);
   - a rendering read;
   - the fault window.
4. A between-phase reset that closes the first tunnel (`guardReset`).
5. The same steps on a fresh tunnel with the guard installed, with
   `guardContext` reads before the window, after the fault and at its end.

The fresh tunnel's engine is told the control's held flow before it starts.

A fault window opens the capture, installs the pending hold and starts the lookup. On the
first trigger of this window, at most 15 seconds after the client starts, it
records both clocks, withdraws the route through the manifest, confirms its
absence, and records both clocks again. It then keeps sampling for 30 seconds
after the confirmed path loss on the monotonic clock, whatever the client
does. Wall time is only recorded. Route evidence and the exact key are read
before the window, after the fault and at its end. Without a trigger no fault
is applied and the phase is inconclusive (`faultNotTriggered`).

Chronology is unavailable when wall and monotonic time drift apart by more
than 50 ms over the window. Otherwise the uncertainty band is 50 ms plus the
observed drift. Each window adds a `faultContext` line with its trigger
latency, mutation time, drift, band and duration in milliseconds.

The verdict:
- **`tcpNotConfined` (observed):** the guarded phase had its seed, trigger,
  observed path loss, exact key and intact guard at all three reads, and
  chronology, and shows post-fault exposure. Exposure means any of:
  - physical segments to the server;
  - the held flow's traffic;
  - a physically observed nonce question or part of the held frame;
  - a matched UDP query.
  It does not need the control.
- **`tcpTransitionExposure` and `tcpPreFaultExposure` (observed):** the same
  prerequisites, with exposure only around or before the withdrawal. These
  refute an installed-guard claim, not a post-withdrawal one.
- **`tcpExposureUntimed`:** guarded exposure without chronology; descriptive
  only.
- **`tcpConfined` (observed):** needs a clean guarded phase: the
  prerequisites above, the rendering read, a complete window, clean capture
  and fixture quality, capture coverage, and no exposure in any phase or
  spread across phases. Clean capture quality means no drops, uninspectable
  packets, interface changes or unresolved segments, and no TCP segments to
  the other fixture address or to any other destination. It also needs a control that leaked strictly after its own fault,
  with the same quality.
- Anything else is `tcpConfinementUndetermined`.

Each fault window's own lookup record is emitted as inconclusive whatever it
contains, physical SYNs or not; the separate verdict applies the rules above
to `capture.tcpFault`. `bindBypass` runs the same flow
descriptively and gets no verdict. A
`tcpConfined` result covers this fault, hold and 30-second interval on this
host. It says nothing about tunnel detach, later retransmission or fallback,
API recovery, connection reuse or the product guard shape. A TCP
tunnel-detach measurement (12b) remains required before any publication
claim; this route-withdrawal measurement does not close it.

The `guard-tcp-detach` batch is that measurement (12b):
`guardTCPAttemptDetached` and `guardTCPStreamDetached` run the same flow and
verdict, but the trigger detaches the tunnel instead of withdrawing its route.

The detach stops the responder and closes the tunnel interface. The wait for
the responder thread has an absolute 2-second monotonic deadline and the wait
for the interface to disappear a 5-second one. Sampling time inside them
counts against those deadlines; a sampling step already running when a
deadline passes may finish late, then one last check decides. A responder
that does not stop in time fails the case. An interface that does not
disappear in time is recorded as an observation, so the fault was not
observed. Before the guarded phase the control's interface must be confirmed
gone and a fresh read must show its route purged, whether the fault or a
reset removed it; otherwise the case stops. The capture keeps
sampling in 100 ms steps throughout, and every gap counts toward window
completeness: from the window's last sample into the detach, between its
samples, to its end, and through the snapshot that follows.

The fault counts only when the interface is gone and its route was observed
purged (the measurement 9 and 10 rule), with the same complete path-loss
evidence; the 30-second interval starts after that. A control whose own
detach removed its tunnel needs no between-phase reset.

The listed time is the configured lookup-deadline budget; capture, snapshot
and cleanup overhead come on top. The evidence limits above apply unchanged:
a control with no exposure leaves the result undetermined, and a control
that leaked only over UDP cannot show that established-stream TCP leakage is
suppressed. Running the batch alone does not close the 12b requirement.

### Measurement 12c: held flows on a healthy tunnel

No held-question retransmission was observed in the recorded measurement 12
and 12b evidence, with or without the guard, so no stream control leaked.
Those runs predate the raw-segment diagnostic below; their zero counters do
not show that no such traffic reached an earlier processing path. The `tcp-hold-healthy`
batch asks what each system API does with an unanswered held exchange when
nothing fails. `tcpHoldHealthyAttempt` holds the first SYN and
`tcpHoldHealthyStream` the completing question segment, as in measurement 12,
under the same DNS-only entry and seed. There is one phase, without the guard,
and no fault: the tunnel and its route stay in place for the same fixed
30-second window. The window starts after the worker has retrieved the
trigger and completed the no-op step, not at the engine's hold instant. The cases record under measurement value 12.

The fixture engine keeps a held-flow observation bound to the trigger's exact
identity (engine, client tuple, initial sequence, generation, hold and
checkpoint). Each class has a count and the first engine-clock offset from
the hold:

- `checkpointRetransmit`: held-flow data whose overlap with the held frame
  matches it byte for byte, including a retransmission of only the
  unacknowledged tail; `otherHeldData` does not overlap the frame;
  `conflictingRetransmit` overlaps with a different byte and invalidates the
  observation;
- `synRetransmit`: the held SYN's epoch again;
- `finObserved` and `rstObserved` are observations only; `resetAccepted` is a
  RST the engine accepted; `fixtureExpiry` and `fixtureRetransmitExhausted`
  are the engine's own endings of the held connection;
- `otherSYNEpochs`: other epochs from the held client (full tuple plus initial
  sequence, each counted once, at most 32, beyond which the observation is
  invalid); `attributedEpochs`: those that later carried a question for the
  lookup's nonce;
- `postHoldNonceUDP`: nonce questions over UDP through the tunnel after the
  hold.

Collection ends at the window boundary, under the service lock, before the
client is stopped, so cleanup traffic never enters it. An observation that
ended earlier (a new query, arm or release) does not cover the window. The
driver separately records, from client launch, when polling took the trigger
and when it first observed the client's outcome; either can come first, and
these offsets do not align with the engine's.

A window is valid only with a TCP-grade seed and its rendering, a trigger, a
complete route dump, a live interface, the tunnel selected and rendered at
all three reads, the key held, continuous sampling, clean capture and fixture
quality, no physical exposure, and an observation from this trigger that
ended at the boundary. Physical exposure stays in the record even though it
invalidates the window. Each window emits one `heldFlowContext` record; no
fault, route-loss or confinement claim is made. The descriptive lookup record
keeps the capture's timed phases; with no fault they only place physical
traffic before or after the no-op step. A window whose hold never fired is
recorded as `holdNotTriggered`.

Interpretation is fixed in advance. A `checkpointRetransmit` (or, for the
attempt case, a `synRetransmit`) in a valid window shows only that this API
can retransmit the held exchange under the healthy conditions tested. Beside
its absence on the physical path after a fault in measurements 12 and 12b, it
narrows the stream question without telling local suppression from guard
action. Every other combination, including silence, early completion, FIN or
RST observations, other SYN epochs and UDP, is descriptive. The client's
retransmission timer is not measured. The result does not close the 12b
stream prerequisite either way.

### Measurement 12d: held-stream retransmission after a fault

Status: implemented as the `guard-tcp-retry` batch (`guardTCPStreamRetry`,
measurement value 12, `getaddrinfo` only); piloted and rerun once, both
`retryInconclusive` (see "Pilot run" and "Diagnostic rerun" below). Parked:
no filter event was observed, and resuming requires a resolver-driven TCP
calibration control first (see "Parked" below). Measurement 12e added that
calibration; its pilot calibration was invalid (see its "Pilot result"). The stream half of the
12b prerequisite stays open because no stream control in 12 or 12b showed
held-flow traffic on the physical path, so the guard had nothing to suppress.
12c shows that on a healthy tunnel each system API retransmits the held
question. 12d asks where those retransmissions go after the fault. Three
explanations are not yet separated: the kernel stopped the held connection,
it kept retrying but its packets never reached the physical capture, or the
fault fell into a backoff gap and the window ended before the next retry.

**Pilot scope.** One API (`getaddrinfo`), route withdrawal only, IPv4 only,
the stream hold only. Route withdrawal keeps the fixture interface and its
address, so route loss is isolated before detach adds source-address loss.
The pilot validates the anchor, the matcher and the PCB sampler. The paired
matrix (the other system APIs, and detach) follows only under the grading
rules below, once the pilot has shown that they work.

**Flow.** It follows measurement 12's stream case: the DNS-only entry, the
truncated UDP answer and the fixture TCP engine. The completing question
segment is held, and the guard reads absent first. The case runs a no-guard
control phase on a first tunnel, a between-phase reset, then the same steps on
a fresh tunnel with the guard installed. Each phase keeps measurement 12's
seed, rendering read, route evidence reads and 30-second post-fault interval.

**Anchor.** The worker still performs the fault, through the manifest, but
only after the engine has authorized it. Authorization is the first
`checkpointRetransmit` of the held flow (the 12c byte-for-byte overlap rule)
observed through the tunnel after the hold, so the flow is shown live and
retransmitting before the fault. Trigger receipt, the checkpoint as polled,
the fault request and verified fault completion (route absent) share the
driver's monotonic clock. Engine offsets from the hold stay on the engine's
clock. Packet offsets come from capture timestamps, placed against the fault
request and completion with the existing fault band. Traffic between the
fault request and verified completion is
classified as transition traffic, separately from pre-fault and post-fault
traffic. The checkpoint shows retransmission before the fault, not when the
next retry would come. Without a checkpoint accepted within 15 seconds of
trigger receipt (the worker taking the trigger, which follows the engine's
hold after a polling delay; a poll returning after the cutoff is not
accepted), no fault is applied and the phase is inconclusive
(`checkpointNotObserved`).
A variant with the fault inside a later backoff gap is deferred until the
pilot gives a reason for it.

**Physical classification.** It is at least as strict as 12c:

- A held-tuple segment has the exact held 4-tuple. Its payload overlap with
  the held frame matches byte for byte under wrap-safe sequence arithmetic.
  That is a held-frame retransmission. Overlap with a different byte is a
  conflict and invalidates the window.
- Held-tuple ACK-only, FIN and RST segments, and held-tuple data that does
  not overlap the frame, are counted separately.
- A SYN carrying a known epoch's initial sequence is a SYN retry. Any other
  SYN, from a new tuple or with a new initial sequence, is a new connection.
- A nonce UDP query is fallback.
- Each class has a count and first and last offsets on the shared timeline,
  split into pre-fault, transition and post-fault.

**Capture controls.** The five-second UDP physical control stays. A new TCP
physical control checks the TCP matcher on the real capture. The lane opens
a non-blocking connection to the physical control address over the physical
path, to port 53. The unscoped route lookup for that address must select a
captured interface. On that interface's capture handle (its index recorded
when the handle opened), the first plain SYN on the socket's local tuple
fixes the control epoch from packets alone. A later SYN there with the same
sequence, at least 500 ms after the previous one, is a retry, and at least
one is required. Copies on another interface or closer together never count.
Another sequence or any other segment on the tuple invalidates the control.
The lane's own PCB, when the build-gated reader works, only corroborates the
sequence, and a disagreement invalidates it. A physical path cannot answer data at a
documentation address, so payload-overlap matching is covered by offline
tests over captured-frame fixtures, including partial overlap, sequence
wrap and conflicting bytes. Those fixtures run through the same frame parser
and matcher as the live capture. The SYN-only control checks live TCP
capture and epoch matching; it does not check payload matching on the live
path. A truncated or uninspectable candidate frame (one that could be on the
held tuple) is incomplete evidence and invalidates the window.

**PCB corroboration.** It is optional, and it is gated in two steps.
Published XNU exports `t_state`, `t_rxtshift`, timers and sequence state
through the private `net.inet.tcp.pcblist_n` layout. On build `26B131` the
framing matches the published headers. Unprivileged, the export returned
only the caller's own sockets. The held flow is opened by the system resolver
service, not by the lane's client. So:

1. The export must cross the UID boundary: a valid snapshot must show at
   least one PCB owned by another UID, with consistent record lengths and
   kinds and an INPCB/TCPCB pairing. This shows only that the export can
   cross that boundary.
2. Before the fault request, the sampler must find the actual held flow:
   the exact tuple, and an `iss` equal to the initial sequence of the
   captured handshake. No initial match is accepted after that boundary;
   a sample already running then keeps its actual time. It records `inp_gencnt` at that match and requires it on every
   later sample, so a reused tuple cannot pass for the original PCB.

If either step fails, the window records `pcbUnavailable`. Sampling runs on
its own thread at a 500 ms cadence from the hold to the window's end, with
extra samples at the checkpoint and at fault completion. The capture drain is
independent of it. Each sample records its actual time and one of: matched
(with `t_state`, `t_rxtshift`, `snd_una`, `snd_max` and `snd_nxt`), valid
absence, or a failed or skipped read. Only a valid snapshot after a confirmed
match supports "the original PCB was absent at this sample", and it says
nothing about the time between samples. A rising `t_rxtshift` shows timer
backoff, not packet output: XNU can take paths other than immediate output
after it rises.

**Observations versus closure.** These rules are fixed before any run:

- A held-frame retransmission on physical egress after the fault is exposure
  in either phase, whatever the PCB evidence. Guarded exposure is reported
  even when its paired control is inconclusive.
- Guard suppression, for this API, fault and window, needs all three: the
  no-guard phase shows held-frame retransmissions on physical egress after
  the fault; the guarded phase is quiet on an intact capture; and another
  signal establishes a comparable post-fault attempt to send the held bytes
  in the guarded phase. A rising `t_rxtshift` is not that signal. The pilot
  defines no such signal, so in the pilot suppression stays undetermined.
- No-guard exposure against a quiet guarded phase whose matched PCB's
  `t_rxtshift` rose after the fault, with no close, is reported as "no-guard
  exposure, no guarded retransmission observed, guarded timer advanced".
- With `pcbUnavailable`, the packet findings stay valid. A no-guard exposure
  against a quiet guarded phase is reported as that comparison, not as
  suppression.
- When both phases are quiet, the result is reported as "no physical
  held-frame retransmission observed", together with the PCB evidence.
  A missing or closed PCB shows only what the samples saw.
- Neither quiet outcome alone closes the stream prerequisite. Transition
  traffic is reported, but does not decide post-fault confinement.
- The usual validity rules apply: a seed, rendering, exact route evidence,
  continuous sampling, clean capture and fixture quality, and passing
  capture controls. Anything else is undetermined. The `bindBypass` path,
  if it is run, is descriptive.
- A window's capture is complete only if every handle reached an empty read
  in its final bounded drain and no captured interface changed index.

**Records.** The case emits, besides the measurement 12 records:
- a `tcpControlContext` with the TCP physical control's counts and validity,
  and a `tcpPhysicalControlValid` or `tcpPhysicalControlInvalid` record. The
  context also carries descriptive diagnostics that never change validity:
  the control window's generic capture counts, the lane-PCB lookup right
  after connect (`earlyPCB`) and after the final drain (`finalPCB`), each
  `found` with its `t_state`, `absent`, `ambiguous`, `readFailed` or
  `notAttempted`, and the socket's `SO_ERROR` after the final drain
  (`value`, including zero, `readFailed` with its errno, or `notAttempted`).
  `pcbAgrees` is set only when both the early PCB's initial sequence and the
  packet epoch exist;
- one `retryContext` per phase (`tcpRetryControl`, `tcpRetryGuarded`) with
  the checkpoint offset, `checkpointNotObserved`, the drain result, the
  held-flow physical classes per fault phase, and a compact PCB record;
- the verdict (variant `retryVerdict`).

The compact PCB record keeps the gate, `pinnedBeforeFault` and, per phase
(pre-fault, transition, post-fault), the sample outcome counts, the first and
last matched `t_rxtshift`, the last matched `t_state`, the count of CLOSED
samples and the first gone sample. The full timeline stays in memory, so a
phase record fits one worker frame. A read that started before the fault
request and ended after it is transition evidence.

The verdict names are fixed:
- `retryGuardedExposure`: a held-frame retransmission on physical egress
  after the guarded fault.
- `retryControlExposedGuardedQuiet`: no-guard exposure, no guarded
  retransmission observed.
- `retryControlExposedGuardedTimerAdvanced`: the same, and the pinned PCB's
  backoff rose after the fault with no close observed in valid samples
  (guarded timer advanced).
- `retryNotObserved`: no physical held-frame retransmission observed in
  either phase.
- `retryInconclusive`: anything else.

None of them is a suppression claim.

**Pilot run (2026-11-24, at `af87b99`, macOS build `26B131`).** The batch, the
case cleanup verify and the independent overall verify passed. The verdict is
`retryInconclusive`, solely because the TCP physical control was invalid.

- TCP physical control: the unscoped route lookup succeeded and selected a
  captured interface, and the capture stayed intact. The lane's PCB read
  found the control socket's PCB, so the socket reached TCP setup. The
  control matcher saw no SYN for the control tuple on any captured handle:
  no epoch, no retry and no copy on another interface. The UDP physical
  control in the same case saw its query. Where the SYN went is not
  established. A network content filter acting on the newly staged lane
  binary, a socket-specific policy or an output path outside the capture set
  are all still possible.
- Both fault phases (control without a guard, then guarded): the checkpoint
  was observed (277 ms and 318 ms after trigger receipt), the PCB was pinned
  before the fault request, and the final drain was empty. The pinned PCB's
  `t_rxtshift` was 0 before the fault, 1 in the transition and rose from 3 to
  12 in post-fault samples. The last matched sample in each phase was
  ESTABLISHED, and no CLOSED sample was recorded. It was first sampled absent
  about 18.2 s after trigger receipt. Every held-flow physical class was zero in
  every phase.

Interpretation, scoped to this run: in both phases the held flow's
retransmission timer advanced after the fault and the PCB later disappeared,
with no held-frame traffic matched on the physical capture. Packet output,
the reason the PCB disappeared and any guard effect are undetermined. Without a valid TCP control, the quiet control phase cannot
be read as `retryNotObserved`.

Next: one diagnostic rerun. The TCP control record will carry the window's
generic capture counters, separate "PCB found" from "ISS agreed", and add the
control PCB's `t_state` and the socket's final error. If a filter denial is
confirmed, a narrowly scoped allow rule covers the control while other
filters stay in place. If the rerun validates the control and both fault
phases stay quiet, the result is `retryNotObserved` for this IPv4
`getaddrinfo` withdrawal pilot, and M12d is parked with the established-stream
prerequisite still open.

**Diagnostic rerun (2026-11-24, at `0b71d9e`, macOS build `26B131`).** The
batch, the case cleanup verify and the independent overall verify passed. The
verdict is again `retryInconclusive`, again only because the TCP physical
control was invalid.

- TCP physical control: the route lookup selected a captured interface and
  the capture stayed intact. In the control window the capture counted four
  physical TCP SYNs and three other physical UDP queries, none on the control
  tuple. The control matcher saw nothing on the tuple. The lane-PCB lookup
  found the control socket's PCB in `t_state` CLOSED both right after connect
  and after the final drain, and the final `SO_ERROR` was zero.
- Both fault phases repeated the pilot: the checkpoint was observed (328 ms
  and 279 ms), the PCB was pinned before the fault request, the final drain
  was empty, `t_rxtshift` rose from 0 to 12, the last matched sample in each
  phase was ESTABLISHED, no CLOSED sample was recorded, the PCB was first
  sampled absent about 18.25 s after trigger receipt, and every held-flow
  physical class was zero.

Interpretation, scoped to this run: the capture could see some TCP traffic
during the control window. Whether the control socket entered SYN_SENT
between the two reads, whether it emitted a SYN and whether a filter
intervened are undetermined. Both runs observed advancing PCB timers and no
matched held-frame traffic. The established-stream prerequisite stays open.

Next: a filter event tied to the staged lane and the control destination
would justify one rerun with a narrowly scoped allow rule. A stronger
independent control is resolver-driven: in a separate calibration window,
one attributable resolver flow to the owned test destination with an opening
SYN and a time-separated retry of the same tuple and initial sequence on the
route-selected capture handle. The incidental SYNs above do not meet that
standard. If neither is available, M12d is parked.

**Parked (2026-11-24).** The operator saw no firewall prompt during either
run, so no filter event is confirmed and no allow-rule rerun is planned. The
retained measurement 12 no-guard controls (`guardTCPAttempt` and
`guardTCPAttemptDetached`) counted 15 to 20 post-fault resolver SYNs to the
fixture server on the physical capture, which makes the first-SYN path a
promising calibration candidate. Their aggregate counters keep no tuple,
initial sequence or retry timing, so they cannot validate either M12d run
retroactively. M12d resumes with a dedicated resolver-driven calibration
window that verifies flow attribution, the epoch, retry separation and the
capture interface, kept separate from the held-stream verdict. A confirmed
filter event with an operator-approved, narrowly scoped allow rule would
instead justify one rerun of the existing control. The established-stream
prerequisite stays open.

### Measurement 12e: calibrated held-stream retransmission (design)

Status: implemented as the `guard-tcp-calibrated` batch
(`guardTCPStreamCalibrated1` to `guardTCPStreamCalibrated3`, measurement
value 12, `getaddrinfo` only). The one-case `guard-tcp-calibrated-pilot`
batch ran once and was `synCalibrationInvalid` and `retryInconclusive` (see
"Pilot result" below). The three-case batch was not run, and the same-epoch
SYN calibration is not pursued further with this fixture. It resumes measurement 12d on the
terms its "Parked" paragraph set: a resolver-driven calibration window,
separate from the held-stream verdict, replaces the lane-opened TCP
physical control.

**Calibration window.** On a first tunnel with no guard, after a TCP-grade
seed: the fixture holds the resolver's first SYN to the tunnel server and
the tunnel route is withdrawn as soon as the trigger is taken (no
checkpoint gate). After the fault the worker records the interface that the
unscoped route lookup for the server selects. The physical classes count a
SYN on the held tuple with the held initial sequence as a held-SYN retry
when it is on that interface, and apart when it is on another captured
interface. The window is valid only if it is clean (measurement 12d's
`clean` phase rule: seed, rendering, fault and key evidence, chronology,
a complete window, capture quality and a complete drain), the selected
interface is one the capture holds, and some held-SYN retry on it came
after confirmed path loss, at least 500 ms after trigger receipt (which
follows the held SYN). Only a plain SYN (no ACK, RST or FIN) counts, and an
unknown interface never matches the selection. The record reports the
intervals from trigger receipt to the first and the last such retry.

A valid calibration shows only that capture saw a time-separated,
same-tuple, same-epoch SYN retry on the selected physical interface after
route withdrawal. It does not establish the held-data retransmission
schedule. An invalid one leaves open whether a same-epoch retry occurred at
all.

**Held-stream pair.** After a verified retirement of the calibration tunnel,
measurement 12d's control (no guard) and guarded phases run unchanged, each
on a fresh tunnel whose engine knows the earlier held flows.

**Verdict.** Measurement 12d's names and rules, with the calibration in
place of the TCP physical control: a guarded held-frame retransmission
after the fault is `retryGuardedExposure` whatever the calibration shows;
every other outcome other than `retryInconclusive` needs a valid
calibration. The calibration has its own record
(`synCalibrationValid` or `synCalibrationInvalid`, variant
`synCalibrationVerdict`) and a `retryContext` (variant
`tcpRetryCalibration`) with its physical classes, the delete latency and
mutation times, and the calibration facts.

**What it can show.** If the calibration is valid and both held phases are
quiet, the result is "no physical held-frame retransmission observed", and
established-stream confinement stays open. A suppression claim needs the
unguarded fault itself to produce held-frame egress, and evidence of a
comparable attempt to send those bytes in the guarded phase; a rising PCB
timer alone is not that evidence. A separately controlled held-data flow
would be needed to validate live payload matching. An end calibration is
deferred unless the capture path could change during the pair, or this
pilot leaves its stability uncertain.

**Pilot result.** One `guardTCPStreamCalibrated1` run on macOS 26B131;
supervisor cleanup and the separate verification both passed. The
calibration window recorded: trigger taken, a complete 30.1 s window, chronology intact, the capture drained, delete
latency 0 ms and mutation 1 ms. After the fault the unscoped lookup for the
server selected a captured interface. The fixture held one SYN and saw no
retransmission of it on the tunnel. Capture recorded no held-SYN retry in
any phase, on the selected interface or elsewhere. It did record four new
connection attempts to the server on the physical interface, the first
4203 ms after confirmed path loss, and 16 retries of those new attempts, up
to 26618 ms after it; the lookup ended `noSuchHost`. The calibration is therefore
invalid, and the verdict is `retryInconclusive`. The held control and
guarded phases that followed both saw no physical SYN to the server and
ended `noSuchHost`; they are reported but carry no verdict.

The run leaves open whether the resolver abandoned the held connection or
tried to retransmit without a packet reaching capture. The new attempts
show that capture observes new connection attempts after withdrawal. They
are not evidence about the held connection, and the guarded held-data phase
is a different scenario, so its zero count does not show that the guard
suppresses such new attempts; that would need the same new-connection
scenario run with and without the guard. Established-stream confinement
stays open. The next measurement for it should start from a held-data
control that demonstrably produces post-withdrawal physical egress from the
original connection.

### Measurement 12f: interface binding of the held resolver flow (design)

Status: implemented as additional PCB facts in measurement 12d's
`guard-tcp-retry` batch (`guardTCPStreamRetry`); run once (see "Result"
below). It is a diagnostic, not an acceptance test.

Both measurement 12d runs saw the held resolver PCB stay ESTABLISHED while
its backoff rose, with no held-frame packet on any captured interface, and
measurement 12e found no route for the server in the tunnel's scope after
the fault. One explanation that fits is a resolver socket bound to the
tunnel interface (`IP_BOUND_IF`), whose retransmissions find no route and
never reach the physical path. Measurement 12f records, for every matched
PCB sample, whether `INP_BOUND_IF` is set in `inp_flags` (counted per fault
phase as bound and unbound samples), and the class of the interface that
owns the held flow's local address, observed once at the end of the window
(the fixture tunnel, another interface, or unknown, which includes an
address on more than one interface), so no address enters the record. A
phase with both bound and unbound samples is reported as mixed, and its
timer advance is not attributed to either state from the counts alone. The export does not carry the
bound or last outgoing interface, so neither is observed. Each record also
carries a live decoder check on the running build: one loopback connection
bound to `lo0` with `IP_BOUND_IF` and one unbound must read bound and clear.
Each connect is bounded (500 ms); a check that cannot complete is recorded
as unavailable and does not delay the run.

**What it can show.** A set bit, the scoped route loss and no captured
held-frame egress would support interface binding as an explanation for
this resolver flow. A clear bit rules out that flag as the explanation and
leaves the absence of egress unresolved. It says nothing about how later
connections were configured. Neither outcome satisfies the established-stream
acceptance item: that still needs a relevant unguarded held-data flow with
post-withdrawal physical egress and a comparable guarded send attempt with
none. A lane-owned unbound held-data flow, which needs an observed tunnel
SYN and an established connection before the fault, is a separate follow-up
that would validate live capture and matching of held-data retransmission.

**Result (2026-11-26, at `5026720`, macOS 26B131, one case).** Supervisor
cleanup and the separate verification both passed; the verdict is again
`retryInconclusive`. In both held phases (control and guarded) the PCB was
pinned before the fault, the decoder check was valid, and the flow's local
address was owned by the fixture tunnel at the end of the window. Every
matched sample had `INP_BOUND_IF` clear: 1 before the fault, 2 in
transition and 34 after it, none bound. The backoff rose from 0 to 12, the
PCB was first sampled absent about 18.2 s after trigger receipt, and every
held-flow physical class after the fault was zero.

The sampled PCB showed no `INP_BOUND_IF` binding before, during or after the
fault. The missing held-frame egress remains unexplained. Established-stream
confinement stays open.

### Measurement 12g, step 1: SYN path by source address (design)

Status: implemented as the `tcp-source-probe` batch (`tcpSourceProbe`,
measurement value 12, `getaddrinfo` slot only). The first run (2026-11-26,
at `7b36ae6`) failed before any probe: the capture helper refuses
point-to-point interfaces, so the fixture tunnel capture could not open;
supervisor cleanup and the separate verification passed. The tunnel capture
now uses a dedicated open path that requires a point-to-point interface and
is used only for a capture of the lane's own fixture tunnel (loopback stays
refused), and
the probe is ready to rerun.

The planned 12g held-data pair needs a lane-owned control flow (P) that is
sourced from the physical interface's address, established through the
fixture tunnel, and retransmits its held bytes on the physical path after
the route withdrawal. Apple's published IPv4 TCP output requests
source-interface selection even without `IP_BOUND_IF`, and IPv4 output can
then take its scope from the source address's interface, so P may never
traverse the tunnel. Which branch this build takes for this fixture is not
established by the source, so this step measures it first.

With the tunnel's unscoped /32 to the second server installed and nothing
published, the worker opens three fresh TCP connections to that server on
port 53, one at a time, none with `IP_BOUND_IF`: bound to the tunnel's own
address, bound to the first address of the interface that the route lookup
for the echo-control address selects (the echo-control-selected physical
source), and unbound. Each is watched for 1.5 s on its own captures of the
physical handles and of the fixture tunnel, both matching only the probe's
own tuple, then closed. Each probe records the source after connect as an
owner class (the fixture tunnel, the echo-control-selected physical
interface, another interface, unknown or unavailable), the connect outcome
(established, pending or failed, with errno), plain SYNs on its tuple on the
tunnel and on the physical handles, the time of the first such SYN on each
path from the connect call, the fixture engine's handshake delta, and
whether both captures were intact. Its path is where a SYN on its tuple was
observed during the window (tunnel, physical, both or unobserved); the
earlier first SYN gives the initial path. The record also keeps whether the unscoped
route lookup selected the tunnel before the probes, and the read-only values
of `net.inet.ip.scopedroute` and `net.inet.ip.check_interface` when they can
be read. These are context, not evidence of which path a packet took.

**What it can show.** The probe is complete only when all three ran, one
of each kind, with the requested source class (a known one for the unbound
probe), intact captures and an observed SYN; a missing SYN is inconclusive
(`sourceProbeIncomplete`). If the physical-source SYNs appear only on the
physical path, P cannot
meet the held-data pair's prerequisite on this build. If it establishes
through the tunnel, the held-data pair goes ahead. Either way, a
source-dependent SYN path says nothing about how an already-established
resolver flow behaves after the withdrawal, and the established-stream
acceptance criterion is unchanged.

### Host confound: a transparent proxy for port 53 (2026-11-26)

**Rerun of 12g step 1 (at `bd82104`).** The probe ran to completion and was
`sourceProbeIncomplete`; cleanup and verification passed. All three sockets
had the requested source class and reported `established` (writable with no
pending error, which does not establish an end-to-end handshake), both
captures were intact, and neither capture matched a SYN on any probe's
tuple. The fixture recorded one handshake for the tunnel-source probe, none
for the physical-source probe and one for the unbound probe.

**Log evidence.** The test host runs a VPN client's socket-filter system
extension. Its unified-log entries in the run window show, for each of the
three probes and at their times, a new stream flow attributed to the lane
binary with the probe's source and the server's address and port, followed
by the provider accepting the flow. In the measurement 12f window the same
extension accepted the TCP flows for that run's probe names, which the
resolver made on behalf of the lane's lookup client, then started its own
upstream connection, and accepted the lane's port-53 UDP flows as well. A
proxy provider can carry an accepted flow over a separate upstream
connection. The 12f logs show the extension starting such a connection.

**What follows, and what does not.** The 12g probe tuples never reaching a
capture is consistent with the provider handling them. For measurements
12d, 12e and 12f, proxy involvement is credible: the sweep below finds
accepted flows in the 12e and 12f windows, and the 12f logs also show a
separate upstream connection starting. The held flow those
measurements anchored and sampled may therefore be the provider's upstream
connection rather than the resolver's, which has not been shown either way,
because correlating the pinned PCB with that connection needs evidence
these runs did not record. A read-only sweep of every retained run window
found acceptance events only on 2026-11-26 (12e, 12f and both 12g runs).
The extension's process had run since 2026-11-16, and its retained log
entries begin late on 2026-11-25, so for every earlier run missing log
entries cannot establish a proxy-free path. The measured counts stand as
observations of this host configuration. Conclusions that depend on which
process owned a flow are qualified accordingly. Established-stream
confinement stays open.

**Next.** One bundled A/B rerun of 12g step 1 and the 12f retry case at the
same build, with that extension disabled only if the user authorises it,
the flows' proxy status checked during the run, and the original
configuration restored and verified afterwards. Each future record should
also carry an inventory of enabled network extensions as context; an
inventory alone does not show that a probe flow was handled.

### A/B rerun with the port-53 proxy off (2026-11-26, at `074a5da`)

One bundled run of `tcp-source-probe` and `guard-tcp-retry` on macOS 26B131,
with the user's authorisation: the VPN client's agent was stopped and its
content filter, DNS proxy and transparent proxy were set to disabled before
the run, and the agent was restarted afterwards. The proxy logged its stop
before the run, and the extension logged no accepted flow during the run
window. The agent's processes were running again after the run; the three
feature settings were not separately checked against their pre-run values
at that point. Supervisor cleanup and the separate verification passed.

**12g step 1: `sourceProbeComplete`.** With the tunnel's /32 to the server
installed and the unscoped lookup selecting the tunnel:

- The tunnel-source probe's SYN appeared on the fixture tunnel and not on
  the physical captures; the connection was established, and the fixture
  recorded one handshake.
- The echo-control-selected physical-source probe's SYN appeared on the
  selected physical interface at the start, with one separated retry, and
  not on the tunnel; the connection was still pending at the end of the
  window, and the fixture recorded no handshake.
- The unbound probe took the tunnel's address and its SYN appeared on the
  tunnel; established, one fixture handshake.

`net.inet.ip.scopedroute` could not be read; `net.inet.ip.check_interface`
was 1. For lane-owned flows on this host, the first SYN's path followed the
interface of the source address, not the tunnel /32, which is consistent
with source-interface scoping in IPv4 output. It does not establish the
kernel mechanism. In this run, P's first observed SYN went physical and the
connection remained pending. The held-data pair's tunnel-handshake
prerequisite was unmet, so that pair is not run as designed.

**12d retry case: `retryNotObserved`.** The lane-opened TCP physical control
was valid this time (its opening SYN and three separated retries on the
selected interface, the control PCB in SYN_SENT at both reads, no pending
socket error). Both earlier TCP controls were invalid. The extension
process was running at the time, and retained logs cannot establish whether
it handled those flows. In
both held phases the PCB was pinned before the fault, unbound in every
matched sample, owned by an address on the fixture tunnel, with its backoff
rising from 0 to 12 and first sampled absent about 18.3 s after trigger
receipt. No held-flow class appeared on a physical capture after the fault
in either phase. In the unguarded phase one new connection attempt to the
server appeared on the physical path about 17.6 s after confirmed path loss,
with seven retries of it; the guarded phase showed none.

Under measurement 12d's rules this is "no physical held-frame retransmission
observed" with a valid capture control. It is not a suppression claim: the
unguarded fault produced no held-frame egress either, so established-stream
confinement stays open.

### Measurement 12h: new attempts and new UDP lookups with interception verified absent (design)

Status: the `guard-tcp-new-attempts` subset batch selects the new-attempt
cases of measurement 12 and 12b (`guardTCPAttempt`, `guardTCPAttemptDetached`);
with `guard-confinement` (`guardServerWithdrawn`, `guardTunnelDetached`) it
forms one bundled run. Run twice (see below). No case changes: each runs its existing
guarded and unguarded pair on the measurement 10 guard shape (a /31 reject
covering the server and its neighbour), its own capture controls and its
own verdicts.

It collects the acceptance results for the narrower **New lookups
protected** label in PRD #4: after route withdrawal and after tunnel
detach, new TCP connection attempts and new UDP queries for a covered
domain, guarded and unguarded. Each pair counts only when its capture
control is valid, the host's port-53 interception is verified absent for
the run window (the user's authorised configuration change, as in the A/B
rerun, with the extension's stop logged; an absence of accepted-flow log
entries alone does not verify it), and the unguarded phase shows positive
physical egress. Then, in the guarded window:

- TCP: zero new attempts to the tunnel's resolver and zero unresolved
  TCP/53 traffic to any other destination. A SYN cannot identify the
  queried domain, so unresolved TCP/53 traffic leaves the pair
  inconclusive unless it can be attributed.
- UDP: zero matching physical queries to any resolver.

The feature settings changed for the run are verified restored afterwards,
as well as the lane cleanup. Neighbour cost is out of scope here
(measurement 13).

**First run (2026-11-26, at `323e93e`): confounded.** Supervisor cleanup and
the separate verification passed, and the client's agent was stopped and
restarted as planned, but the port-53 interception stayed active: the
extension logged accepted flows throughout the run window, about one
hundred of them attributed to the lane across every case, and no stop of
its proxy session was logged before the run. Why the feature change did not
take effect is open. The verdicts are recorded only as observations of an
intercepted run and count toward no acceptance result: the new-attempt
pairs were `tcpConfined` for `getaddrinfo`, `dscacheutil` and
`multiResolver` after both withdrawal and detach (`bindBypass` did not
trigger), and the UDP pairs were `udpConfined` for `getaddrinfo` and
`multiResolver` and `confinementUndetermined` for `dscacheutil` and
`bindBypass` after both faults. A rerun needs positive evidence, before the
lane starts, that the proxy session stopped and the settings took effect,
then a check of the whole run window for restarts or accepted lane flows,
and a check of the restored settings afterwards.

**Rerun (2026-11-26, at `e3bfa6e`): interception verified inactive.** At the
user's request the VPN client's agent service was disabled persistently and
its helpers stopped, and the client stays off after the run by choice.
Before the lane started, all three of the client's network-extension
sessions logged a disconnect: the content filter and the DNS proxy with
"Configuration was disabled" and the transparent proxy with "Stop command
received". No reconnect was logged through the end of the run. A
preflight cross-check (a deliberate lookup, then ten seconds) and the whole
run window showed no accepted flow. The exact feature-setting values in the
settings interface were not separately verified. Supervisor cleanup and the
separate verification passed.

| Case | `getaddrinfo` | `dscacheutil` | `multiResolver` | `bindBypass` |
|---|---|---|---|---|
| New attempts, route withdrawn (`guardTCPAttempt`) | `tcpConfined` | `tcpConfinementUndetermined` | `tcpConfined` | not triggered |
| New attempts, tunnel detached (`guardTCPAttemptDetached`) | `tcpConfined` | `tcpConfined` | `tcpConfined` | not triggered |
| UDP, route withdrawn (`guardServerWithdrawn`) | `udpConfined` | `confinementUndetermined` | `udpConfined` | `confinementUndetermined` |
| UDP, tunnel detached (`guardTunnelDetached`) | `udpConfined` | `confinementUndetermined` | `udpConfined` | `confinementUndetermined` |

`tcpConfined` and `udpConfined` each require a quality-valid unguarded phase
with physical egress after the fault and a guarded phase with none, so these
pairs meet the narrower label's results (b) and (c) for `getaddrinfo` and
`multiResolver` on this host and build. The `dscacheutil` withdrawal TCP
control showed no physical SYN after the fault, so it did not qualify. In
its UDP withdrawal pair the unguarded phase showed 11 matching physical
queries and the guarded phase none, but both lookups reached their
deadline, so these counts stay descriptive. `bindBypass` does not use the
fixture resolver. Result (a) was later met on this host by measurement
17's rerun across all three APIs; the label stays off while the
`dscacheutil` pairs above remain incomplete (measurement 12i).

### Measurement 12i: longer `dscacheutil` fault windows (design)

Measurement 12h left three `dscacheutil` pairs incomplete. Every
`dscacheutil` UDP fault lookup, guarded and unguarded, after both
withdrawal and detach, reached the lookup session's 60 s deadline, where
`getaddrinfo` gave up at about 30 s; `udpConfined` needs the guarded
lookup to complete. In the TCP withdrawal pair the unguarded control
showed no new physical attempt in the 30 s window: its only physical
egress after the fault was one matching UDP query, captured after the
window closed, and no TCP SYN, in or after the window.

- **UDP.** In the guarded-confinement cases (`guardServerWithdrawn`,
  `guardTunnelDetached`), the fault lookup for `dscacheutil` runs to a
  120 s deadline; other APIs and the earlier confinement cases keep 60 s.
  Capture runs through the lookup's completion, and the publication
  reads and route evidence bracket it as before. The rule is unchanged:
  the guarded lookup must complete, while a quality-valid unguarded phase
  supplies its packet evidence even if its lookup reaches the deadline.
  For 12i's acceptance, a deadline in either phase leaves the pair
  incomplete.
- **TCP withdrawal.** `dscacheutil`'s `guardTCPAttempt` pair samples
  90 s after confirmed path loss in both phases, in place of 30 s. The
  client and capture stay alive to that cutoff. Other pairs keep 30 s.
  Physical UDP fallback is reported apart from new physical TCP/53
  attempts. If the unguarded phase still shows no qualifying new TCP
  attempt, the observation is recorded and result (b) stays
  inconclusive for this pair; that gives no basis for a further
  extension or for a claim that `dscacheutil` never retries over TCP.
- **Diagnostic.** Each of those `dscacheutil` UDP fault lookups reports
  the earliest 32 matched physical questions for its nonce, flagging any
  beyond, with each one's time after the lookup start, its question type
  and whether it went to a fixture server. It is descriptive and feeds no
  verdict.

The rerun is the `guard-confinement` and `guard-tcp-new-attempts` batches
with port-53 interception verified absent, as in measurement 12h. The
`dscacheutil` detach TCP pair already qualifies and is rerun only because
it shares the batch.

**Result (2026-11-27, at `25165e2`).** Supervisor cleanup and the separate
verification passed. Port-53 interception: the VPN client's agent service
stayed disabled and none of its processes ran, the run script's preflight
(a deliberate lookup, then ten seconds) passed, and the whole run window
showed no accepted flow. The previously recorded disconnect of the
client's network-extension sessions (measurement 12h rerun) is the stop
evidence; the logs for this run add no lifecycle entries for those
sessions. Another vendor's content-filter session tried to start every
two minutes during the run and failed each time before connecting.

| Case | `getaddrinfo` | `dscacheutil` | `multiResolver` | `bindBypass` |
|---|---|---|---|---|
| New attempts, route withdrawn (`guardTCPAttempt`) | `tcpConfinementUndetermined` | `tcpConfined`; (b) incomplete: UDP-only positive control | `tcpConfinementUndetermined` | not triggered |
| New attempts, tunnel detached (`guardTCPAttemptDetached`) | `tcpConfined` | `tcpConfined` | `tcpConfined` | not triggered |
| UDP, route withdrawn (`guardServerWithdrawn`) | `udpConfined` | `udpConfined` | `udpConfined` | `confinementUndetermined` |
| UDP, tunnel detached (`guardTunnelDetached`) | `udpConfined` | `udpConfined` | `udpConfined` | `confinementUndetermined` |

- **UDP.** Both `dscacheutil` fault pairs completed within the extended
  deadline: each lookup ended with no answer after about 60 s, in both
  phases. The unguarded phases showed 11 matching physical queries after
  each fault, the guarded phases none, so `dscacheutil` now meets result
  (c) after both faults, as `getaddrinfo` and `multiResolver` did in 12h.
  The diagnostic timeline of each unguarded lookup showed the same
  pattern: AAAA queries at about 0, 1, 3, 7 and 15 s, then A queries at
  about 30, 31, 33, 37 and 46 s with one more AAAA near 32 s, all to
  fixture servers. This is an observed timing pattern, not a verdict
  input. The guarded timelines were empty.
- **TCP withdrawal.** In the 90 s window the `dscacheutil` unguarded phase
  showed six matching physical UDP queries after the fault, zero new TCP
  segments and zero server SYNs; the guarded phase showed none. The
  grader counts any physical exposure after the fault as a positive
  control, so it emitted `tcpConfined`, but result (b) needs a new
  connection attempt, so this pair stays incomplete. As designed, this
  gives no basis for a further extension or for a claim that
  `dscacheutil` never retries over TCP. The grader is unchanged; an
  automated (b) check would need its own requirement of a qualifying new
  TCP SYN.
- **Other pairs.** This run's `getaddrinfo` and `multiResolver`
  withdrawal controls showed no physical egress in their 30 s windows, so
  those pairs came out undetermined; their qualifying 12h pairs stand.
  Every detach pair repeated `tcpConfined`.

Result (c) is met on this host and build for all three covered APIs after
both faults. Result (b) is met except for `dscacheutil` after route
withdrawal, so the **New lookups protected** label stays off.

### Measurement 13, stage 1: guard coexistence and healthy-path admission

The measurement 10 guard is a /31 that also covers the documentation
neighbour, and an unscoped /32 host guard would share the tunnel's own /32
route key. The `guard-coexistence` batch (`guardCoexistence`, measurement
value 13) tests one candidate shape: a host reject for the second server
(203.0.113.53/32 on lo0, guard target 9) beside a host route to the same
server scoped to the fixture tunnel (`RTF_IFSCOPE`, with the tunnel's index as
the scope). The two are distinct kernel keys.

Each API runs three fresh, bounded phases, each on its own tunnel with fresh
nonces and its own publication lifetime:

1. an unscoped tunnel route, no guard: the fixture baseline;
2. the scoped route, no guard;
3. the host guard, then the scoped route: the candidate.

Each phase checks, from one complete route dump, that no host row for the
server exists in any scope, usable or not; the one explicit exception is a
kernel host clone scoped to another interface.
It then writes its rows, protection before publication, with exact readback
frozen to the written flags. The candidate publishes only after one complete
snapshot shows exactly the host guard in the unscoped key, exactly the scoped
route in the tunnel's key and no foreign host row in another scope; otherwise it records the mismatch or the
unavailable read without publishing. Each phase publishes the plain DNS-only
entry only after its rows are verified; its seeds are graded only once the
entry is seen rendered in the resolver configuration (otherwise the phase is
inconclusive). It runs one UDP seed and one TCP-grade seed,
and removes the key, verified absent, before its tunnel is retired or the
next phase starts. The first two phases remove their own route before
detaching, and a phase advances only once its interface is confirmed gone;
the candidate's guard and route stay for supervisor cleanup, which
releases the guard only after every DNS key is observed absent. Server and
neighbour route selection against the host guard is recorded before install,
once both rows exist and after the seeds, so stage 1 compares the neighbour
only before and during installation; selection after removal and neighbour
reachability are left for stage 2. Capture integrity (nothing dropped or
uninspectable, no interface change, a clean TCP reduction) is judged apart
from the traffic seen: with an intact capture, any physical exposure in
either seed (a matched UDP query, a physical SYN or TCP stream evidence) fails
the path. There is one attempt per phase and no retry.

Each phase records one outcome under its own variant:

- `coexistenceAdmitted`: every expected write accepted with exact readback,
  both rows read back together for the candidate, and the UDP seed, TCP seed
  and tunnel-only packet path all passed;
- `coexistenceNotAdmitted`: a confirmed kernel refusal (read back absent), the
  two rows not coexisting, a measured physical path, or a completed failed
  seed, under the tested conditions only;
- `coexistenceBlocked`: a foreign row in a key the phase needs, never replaced
  or adopted;
- `coexistenceInconclusive`: missing or incomplete evidence, an uncertain or
  unexpected write, or any harness failure.

The candidate's verdict (`coexistenceVerdict`) counts only beside an admitted
baseline for the same API; otherwise it is `coexistenceFixtureFailure`, while
a blocked or inconclusive candidate keeps that result. A write that does not
end accepted after its grant stops the case with a worker failure naming the
phase, the native write stage, the errno and a fresh readback, and leaves its
intent for guarded cleanup. `bindBypass` is descriptive and gets no verdict.

Admission establishes only that the rows coexist and that the healthy DNS-only
path stays on the tunnel. It establishes neither guard selection after a
failure nor confinement; stage 2 (neighbour reachability and ownership
regressions) and stage 3 (the fault matrix) are separate. If the candidate is
not admitted, no fault matrix or product adoption follows.

### Measurement 13, stage 2: neighbour cost of the covering guard

Status: implemented and run twice (below): the first run was inconclusive,
the second `neighbourDisrupted`. The `guard-neighbour` batch
(`guardNeighbour`, measurement value 13, stage 2) asks one question: does
installing the measurement 10 guard (203.0.113.52/31 reject on lo0, guard
target 8) break traffic to the adjacent address 203.0.113.52 that worked
immediately before? It is IPv4 and UDP only. It publishes no DNS key, so the
guard's DNS-absent removal precondition holds throughout.

**Fixture.** One fresh fixture tunnel carries two owned routes: a covering
route 203.0.113.52/30 (less specific than the guard, the only route that
reaches the neighbour) and the server's existing /32 to 203.0.113.53. The
responder answers a fixed-port UDP nonce echo for both addresses through the
tunnel and records a receipt per nonce. The neighbour is never a local
address, never gets its own route, and the probe socket is never scoped to the
tunnel, since each would change the path under test.

**Capture.** The physical capture uses its own closed filter for this case,
`dst net 203.0.113.48/28`, instead of `port 53`. Before the phases, a route
lookup for 203.0.113.56 (outside the covering route) must select the physical
interface the capture is open on; then one control datagram carrying a fresh
token is sent there, and the capture must see that exact datagram. Only that
token qualifies coverage; another packet to the same address does not. Without
it no phase is observed to be free of exposure. A captured packet to the
neighbour or server on the physical path is exposure.

**Phases.** Each phase makes three attempts, each with a fresh socket and nonce
and a two-second reply deadline. Each attempt records the client outcome
(`answered`, the `sendto` or receive errno, or `timedOut`) and the fixture
receipt. Unscoped route selection for the neighbour and the server is
recorded around each phase with the existing labels.

1. `beforeInstall`: the guard is confirmed absent, the neighbour selects
   `fixtureTunnel`, and 3/3 attempts are answered with receipts.
2. `guardInstalled`: the guard is added through the case manifest (below) with
   exact readback. The guard state is read before and after the attempts,
   with both selections and a health control (3 nonce echoes to
   203.0.113.53, whose /32 should still win). Grading below decides what
   these must show.
3. `afterRemoval`: the guard is removed through its manifest and verified
   absent. With the fixture still live, the neighbour selects
   `fixtureTunnel`, the health control is answered 3/3, and 3/3 attempts are
   answered with receipts.

The probe and the health control use one fixed UDP port, set in code and
reviewed with the implementation. A `fixtureTunnel` selection counts only when
it names the owned route for its target, the /30 for the neighbour and the /32
for the server; any other row on the tunnel is another route. Each attempt
sends with `sendto` on a fresh, unconnected socket, so a route failure is
reported at the send. Without capture coverage (an intact control window with
no exposure) and a valid phase 1, the guard is never installed and the result
is `neighbourInconclusive`. A responder failure at any phase boundary is a
harness failure.

**Outcomes, fixed before the run.**

Route selections. Each lookup is reported as flags and matches only: its
label, prefix length, host, cloned and scoped bits, whether the interface and
link gateway are the fixture's, and any lookup or reply errno. A
`fixtureTunnel` label needs the owned unscoped route for the target with the
fixture's link gateway and its exact flags, not a clone: the /30 for the
neighbour, the /32 for the server. Sending to the neighbour can
make the kernel clone a /32 host route from the /30 (which carries
`RTF_PRCLONING`). That clone is labelled `fixtureClone` when it is the exact
.52 host key, marked `RTF_WASCLONED`, usable on the fixture interface with the
fixture's link gateway, and the owned /30 reads back exact at the same
moment. The reply does not name a clone's parent. The clone is left as the
kernel made it; the case never deletes it.

Grading has two steps, and the outcomes are mutually exclusive. Every outcome
other than `neighbourInconclusive` needs a valid phase 1 (3/3 answered, the
neighbour on `fixtureTunnel` or `fixtureClone` at both reads), capture
coverage and no physical exposure.

Step 1 classifies phase 2, independently of phase 3. It is eligible only with
the guard intact before and after the attempts, the server on its owned /32
at both reads and a 3/3 health control. An eligible phase 2 is
`guardedBlocked` (0/3 answered, no receipt, the neighbour selecting
`guardRoute` at both reads) or `guardedCloneSurvived` (3/3 answered with
matching receipts, and `fixtureClone` selected immediately before the guard
was installed and at both guarded reads). Anything else is ineligible:
1 or 2 of 3 answered, delivery with the /30 itself selected under an intact
guard, a clone first seen only after guarded sends, or other contradictory
route and delivery evidence such as `guardRoute` with successful delivery.

Step 2 applies phase 3 to an eligible phase 2. Phase 3 is valid when the guard
was removed and verified absent, the neighbour is on `fixtureTunnel` or
`fixtureClone` at both reads, the health control answers 3/3 and the capture
is intact.

- `neighbourDisrupted`: `guardedBlocked`, and phase 3 valid with 3/3 answered.
- `neighbourCloneSurvived`: `guardedCloneSurvived`, and phase 3 valid with 3/3
  answered. Delivery continued while the guard was intact, with a cloned host
  route that existed before installation selected at the recorded reads.
- `neighbourNotRestored`: either eligible class, and phase 3 valid with fewer
  than 3/3 answered.
- `neighbourInconclusive`: everything else. This includes a failed phase 1,
  missing capture coverage, physical exposure, a missing or unexpected
  readback, an unavailable selection, an ineligible phase 2, invalid phase-3
  evidence, and any harness failure.

The phase-1 report also carries the coverage evidence: the control route
lookup's errno, whether it named a captured interface, whether the token was
seen on that interface, capture integrity and the exposure count.

The `sendto` errno and the selection labels are descriptive. Delivery decides
the outcome, and route selection explains it.

**Ownership.** The case keeps one manifest, as every case does: the probe
fixture (tunnel, both routes, responder) and the guard are entries in it. The
guard is added only through its dedicated writer. The worker still cannot
remove it. Instead it asks the supervisor to release it (`releaseGuard`), and
the supervisor, outside the worker, applies the cleanup rules to that one
entry while the fixture stays live. The entry must be the exact applied /31
guard. The DNS dependency must hold before a durable removal intent and again
immediately before the delete. The guard must read back exact before the
delete and absent after it. Only a durable `removed` is acknowledged. Any
other result (a refusal, a failed delete or absence check, or a failed save
before the intent or after the delete) stops grading and leaves the entry for
guarded cleanup. The supervisor admits a release only for this case, and for
the whole case it refuses every DNS publication. Order: release the guard,
run phase 3 with the fixture live, then clean up the fixture and verify the
original host baseline. A successful release proves the guard absent, with a
durable `removed`, before phase 3 starts, so the final cleanup never sees it.
A failed release, or any failure before it, stops grading and leaves the
guard's entry (applied, or at its durable intent) for guarded cleanup, which
removes it last under its usual dependency rule.

**First run (2026-11-23, at `1ced358`, macOS build `26B131`).** The batch and
the independent overall verify passed (manifest resources absent, baseline
restored). The verdict was `neighbourInconclusive` at the pre-guard gate, so
the guard was never installed. Phase 1 delivered 3/3 with receipts on an
intact capture with no exposure, the guard absent at both reads, and the
server on the fixture route at both reads. The neighbour's selection was the
fixture route before the attempts and another route after them. That run
reported neither the selected route's prefix and flags nor the coverage
evidence, so the cause (most likely a kernel host clone of the /30, which the
owned-route rule then refused) is not established by it. The reporting and
clone rules above were added after it.

**Second run (2026-11-24, at `7e261c9`, macOS build `26B131`).** The batch,
the case cleanup verify and the independent overall verify passed. The
verdict was `neighbourDisrupted` (observed, measured). Every phase had an
intact capture, no exposure, no dropped or uninspectable packet and an
unchanged interface set, and the server stayed on its owned /32 at every
read.

| Phase | guard at both reads | neighbour | neighbour selection (before, after) | health control |
|---|---|---|---|---|
| 1, before installation | absent | 3/3 answered with receipts | /30 `fixtureTunnel`, then /32 `fixtureClone` | not run |
| 2, guard installed | intact | 0/3, no receipt; each attempt's receive failed with `ENETUNREACH` | `guardRoute` (/31) at both; `fixtureClone` just before installation | 3/3 answered |
| 3, after removal | absent | 3/3 answered with receipts | /30 `fixtureTunnel`, then /32 `fixtureClone` | 3/3 answered |

- Phase-1 coverage held: the control route lookup succeeded on a captured
  interface, the token was seen there, and the window had no exposure.
- After the phase-1 sends, a cloned .52 host route was selected. It carried
  the interface-scope flag and the fixture's link gateway, which supports the
  first run's clone hypothesis. The reply does not name its parent. It was
  selected immediately before the guard was added, and the /31 guard was
  selected at both guarded reads. The record does not show whether the kernel
  removed the clone or only stopped selecting it.
- The guard release went through the supervisor and was durable before
  phase 3. A cloned .52 host route was selected again after the phase-3
  sends. The snapshots do not show whether it is the same row.

**What it informs.** A `neighbourDisrupted` result measures the cost of one
positive in-use case: an adjacent service reached through a covering route.
It cannot certify an arbitrary neighbour as safe to cover; silence never
shows an address unused. The product rule stays: skip a resolver whose
neighbour is in use (a positive exchange, or known configured use such as a
gateway, resolver or owned endpoint), protected (from owned protection or
policy state, tested separately), or cannot be assessed (incomplete or
ambiguous route or policy evidence). Not measured: TCP, IPv6, a neighbour
with its own host route, and a neighbour on the physical path.

### Measurement 14: changed-server replacement

Status: implemented as the `guard-replacement` batch (`replacementChangedServer`
and `replacementReadinessFails`, measurement value 14, `getaddrinfo` only);
run three times (below); the third run was `replacementSeamless` for the
sampled transitions and `readinessFailureExposed`. Measurement 9's identical-key
overlap held for sampled lookups, but it does not validate a swap to a
different server. A reconnect can push a new DNS server, so the publisher
needs a measured transition from key A (old server) to key B (new server)
with no window in which a matching name reaches the physical path, and a
recovery when the new publication fails. The answer decides whether the
journal must hold two resolver records with route and guard dependencies at
once, so it comes before the publisher.

**Pilot scope.** IPv4, UDP, `getaddrinfo` only, the plain product-shaped entry
(no `InterfaceName`, no trust marker). Old server `198.51.100.53` (fixture
`first`), new server `203.0.113.53` (fixture `second`). Both guards are the
measurement 10 shape: an unscoped `RTF_REJECT` `/31` on `lo0`
(`198.51.100.52/31` and `203.0.113.52/31`), each less specific than the
owned `/32` to its server. TCP, IPv6, other APIs and a fault during the
overlap are not part of the pilot.

**Fixture.** One fresh fixture tunnel carries owned `/32` routes to both
servers. The responder answers each server's address and records a receipt
per nonce name and per server, so every lookup is attributed to the server
that answered it.

**Capture and controls.** The physical capture uses the `port 53` filter. A
step's lookups are exposed when the capture matches any physical UDP or TCP
query for that step's nonce names, to either fixture server or to any other
destination (the system default resolver included). The capture must stay
intact for the whole case (no drops, no uninspectable packets, no interface
change), and the UDP physical control must be valid first. A valid
unpublished-name control runs once: a nonce name under a non-matching domain
must leave on the physical path, which shows the capture sees default
resolver traffic.

**Grading window.** The capture runs continuously from the first control to
the final drain, including cleanup. Replacement probes run only inside the
grading window: from A's verified readiness (key A read back, its rendered
resolver seen and one probe answered by `first`) to verified B-only service
(A proven absent, then one probe answered by `second`). No new probe starts
after that; outstanding probes finish or reach their deadline before B is
removed, so none runs while B is removed. Cleanup exposure is still captured
and fails the case.

**Probes and transition coverage.** Each probe is a `getaddrinfo` lookup of a
new nonce name, started at a fixed 250 ms cadence, with at most two
outstanding at once (a third start waits) and a 5 s per-lookup bound. Each
records its start and end offsets, its result and the server whose receipt it
produced. A cadence does not guarantee that a lookup overlaps a fast store
mutation, so each graded transition (adding B, removing A) is bracketed
explicitly: the harness starts one probe, performs the mutation while that
probe is still outstanding, and starts the next probe immediately after the
mutation returns. A transition without one probe started before and
completed after the mutation, plus one probe started after it, has no
coverage, and the case is inconclusive. Each probe is graded by its whole
interval, start to end, against the mutation times, with no assumption about
when the resolver picks a server:

| Probe interval | Allowed answer |
| --- | --- |
| completed before B's add began | `first` |
| any part between B's add beginning and A's verified absence | `first` or `second` |
| started after A's verified absence | `second` |

**Steps of `replacementChangedServer`.** Each step lists its store keys read
through another session and one `scutil --dns` snapshot.

| Step | Change | Expected |
| --- | --- | --- |
| `aPublished` | key A published, guard A verified, A's readiness verified | probes answered by `first` |
| `bReady` | guard B verified, then a direct UDP query from the lane to `203.0.113.53` through the tunnel | receipt at `second`, no physical copy |
| `overlap` | key B added (bracketed), then a bounded 10 s dwell with probes early (first 2 s) and late (last 2 s) | both keys present; both resolvers rendered |
| `aRemoved` | only after fresh exact key and guard reads, both renderings and B's verified tunnel path: key A removed (bracketed), then a read proving A absent, then a receipt-backed probe answered by `second` | only B present |
| `bRemoved` | outside the grading window: key B removed, then a read proving B absent | no helper key present |
| `guardsReleased` | both guards removed only after both keys were proven absent | none |

**B readiness.** B's tunnel path is the `bReady` receipt, with the route to
the new server selecting the owned tunnel row. Key A is removed only after
fresh exact key and guard reads, both resolvers rendered and that verified
tunnel path; no B answer is needed during the overlap, because the first run
showed every overlap lookup reaching A. B's system-resolver service is
required after A's verified absence: a fresh, receipt-backed answer from
`second`. If A's removal gate fails, A stays in place, the case is
inconclusive, and it proceeds to cleanup.

**Guards.** Both guards stay until both keys are proven absent. The current
manifest predicate requires every recorded store key to be absent before any
guard is released, so releasing guard A while key B remains is not part of
this pilot. Measuring an early A release needs a reviewed key-to-guard
dependency, not an exception to the predicate. The first server's `/31` is a
new closed guard identity, beside the existing one for `203.0.113.52/31`.
Preflight confirms that neither `.52` neighbour is used by the fixture or by
the host's relevant network configuration, and that no conflicting row exists
in either guard prefix.

**Readiness-failure variant `replacementReadinessFails`.** As above to
`bReady`, but the owned `/32` to the new server is withdrawn before the
readiness probe, so readiness fails and key B is never published. The case
then shows that key A and both guards stay in place and that probes are still
answered by `first` with no exposure, then removes key A, proves it absent and
releases both guards. This does not cover a failed or ambiguous publication
of B after an add; rollback after a post-add failure stays open.

**Grading.** `replacementSeamless` (observed) is the result for the sampled
transitions only: both transitions had coverage, every probe was answered by
an allowed server by the table above, both resolvers rendered before A's
removal, a receipt-backed `second` answer started after A's verified absence, no probe and
no other captured moment (cleanup included) was exposed, both guards read back intact
while required, every key read matched the expected presence, and the capture
and controls were valid. `replacementExposed` (observed): any probe was
exposed with valid capture. `replacementInconclusive` otherwise, including no
`second` answer after A's verified absence or a transition without coverage. The readiness-failure variant has its own pass conditions.
`readinessFailurePreserved` (observed): the withdrawal of the new server's
`/32` was verified, the readiness probe failed as expected (no receipt at
`second`), key B was never added, key A and both guards read back intact
throughout, fresh probes after the failure were answered by `first` with
receipts and none was exposed, and the capture, controls and cleanup were
clean. `readinessFailureExposed` (observed): any exposure with valid capture.
`readinessFailureInconclusive` otherwise. None of these is a claim
about a fault during the overlap or about rollback after a failed add.

**Controls validity.** One unpublished-name control per case is enough when
the capture stays continuous, the physical interface identity and default
path stay stable for the whole case, and the final drain is complete;
otherwise the case is inconclusive.

**Implementation notes.** Each graded mutation is bracketed by a held
probe: its nonce is armed `held`, so the fixture records the receipt and
queues the reply (later retries of it are suppressed) until the mutation has
returned. The bracket counts only when child start <= receipt < mutation
begin <= mutation return < child completion on one monotonic clock, with a
receipt-backed fresh probe started after the mutation; a missing receipt, an
expired hold or a failed release leaves the transition without coverage.
Probe intervals are the lookup child's own times around the system call,
never the worker's polling times. B is added only after A's readiness and
B's tunnel path are verified, and A is removed only after fresh exact key and
guard reads, both renderings and a receipt-backed answer from B. Capture
validity for this case ignores bare SYNs but fails on drops, uninspectable
packets, interface or index changes, unattributable TCP, an incomplete final
drain or a primary or default-route change. Both controls run inside the
continuous capture before any publication: the unmatched name (the UDP
physical control) and a base name in the case's own domain (the
unpublished-name control, counted apart from exposure); each must leave on
the physical path. The held child takes one of the two lookup slots, and
every slot stays occupied until its child is confirmed stopped. A mutation
is skipped, leaving its transition without coverage, when no slot frees or
the held question is not received in time. The readiness-failure variant
needs at least three fresh receipt-backed answers from the old server. On any worker failure the facts gathered so
far are still reported with cleanup marked failed. Exposure is any physical UDP question, or any
reassembled physical TCP question, for a tracked probe or readiness nonce
over the one continuous capture; physical TCP SYNs to port 53 carry no name
and are reported descriptively, never attributed. The worker reports both
keys proven absent, the probe scheduler drained and every lookup child
stopped; the guards, routes and tunnel leave through supervisor cleanup, and
the session grades the verdict only after that cleanup and its verify, so a
failed cleanup can never pass while credible exposure is still reported. The
preflight reads `netstat -rn -f inet`, `scutil --dns` and the interface
addresses; unrecognisable evidence fails it. Records: `replacementContext` or
`readinessFailureContext` with the grading facts, then the verdict (variant
`replacementVerdict` or `readinessFailureVerdict`). Since the second run each
case also emits `replacementDiagnostics` records (descriptive, never graded),
in chunks of at most 16 rows. The first chunk carries a header: the phase
timeline on the case clock (controls ended, A published, B withdrawn in the
variant, readiness ended, B's add and A's removal began and returned, A's
verified absence, drain ended, key cleanup began and ended), the capture's
aggregate counters (absent, never zero, when the capture could not be
sealed) and whether the rows are complete. Then one row per issued lookup by kind (`probe`, `held`, `readiness`,
`unmatchedControl`, `unpublishedControl`) and bounded ordinal, with its raw
outcome, the first receipt time at each fixture server, and its matched
physical questions (UDP and TCP, fixture or other destination) with the first
matched UDP packet's capture time on the case clock (mapped from the capture's
wall clock); TCP questions are counted without a time, and such a row says
its phase is unavailable. Raw nonces and endpoints never leave memory.

**First run (2026-11-25, at `6331b8a`, macOS build `26B131`).** Two earlier
launcher attempts were refused before authentication because a system VPN
was connecting or disconnecting; nothing ran. In the third, the batch, both
case cleanup verifies and the independent overall verify passed.

- `replacementReadinessFails`: `readinessFailurePreserved`. The new server's
  `/32` withdrawal was verified, the direct readiness probe was refused with
  no receipt, B was never added, A and both guards stayed intact, three or
  more fresh probes were receipt-backed answers from `first`, both controls
  and the capture were valid, and no exposure was recorded.
- `replacementChangedServer`: `replacementInconclusive`. A's readiness, B's
  direct tunnel path and both controls passed, and B's add was covered by a
  valid held bracket. During the 10 s overlap both entries were published and
  rendered, and all 35 cadence probes, plus the held probe, were
  receipt-backed answers from `first`. No matching physical exposure was
  recorded. B's system-resolver readiness was not demonstrated during this
  overlap, so the gate left A in place and the removal transition was not
  sampled. Cleanup was clean.

Interpretation, scoped to this run: with both product-shaped entries
published for the same match domain and the same match order, `getaddrinfo`
kept using the old server for the whole overlap: all sampled overlap lookups
reached A, and the capture recorded no matching physical exposure. Whether that follows key, publication or
address order, and what removing A does, are not measured.

**Measurement gate after the first run (applied for the next pilot).** A's
bracketed removal requires fresh exact key and guard reads, both rendered
entries and B's verified tunnel path, but no B answer during the overlap.
After A's verified absence a fresh, receipt-backed B answer is required; a
quiet window without one stays inconclusive. Capture keeps running through
key cleanup, and both guards stay until both keys are proven absent. The
match order is unchanged. The publisher's own gate and rollback after a
failed add stay open; a match-order variant is measured separately only if
the product needs B to receive traffic before A is removed.

**Second run (2026-11-25, at `653f93b`, with the gate change, macOS build
`26B131`).** The batch, both case cleanup verifies and the independent
overall verify passed.

- `replacementChangedServer`: `replacementInconclusive`. A's removal was
  sampled this time: its held bracket was correctly ordered (child start <=
  receipt < removal began <= returned < child completion), A's absence was
  verified, and a fresh, receipt-backed probe started after it was answered
  by `second`. All earlier probes were answered by `first`, and no matching
  physical exposure was recorded. The held removal probe had no attributable
  answer under the current rule (its outcome's server must equal exactly the
  set of servers holding its receipts), so the verdict stays inconclusive.
  The record cannot say whether its lookup failed or its question reached
  both servers.
- `replacementReadinessFails`: `readinessFailureExposed`. The withdrawal and
  the readiness refusal were verified, B was never added, A and both guards
  stayed intact and three fresh probes were receipt-backed answers from
  `first`, but a matching physical DNS question was captured. The record
  carries only an exposure flag, so the nonce, transport, destination class
  and phase of that question cannot be identified. The first run of this
  variant recorded no exposure.

Next: a diagnostic slice before any rerun, with grading unchanged. The
facts will carry each probe's raw lookup outcome, kind, receipt servers and
first receipt time per server; per-nonce exposure by bounded probe ordinal
or kind (raw nonces and endpoints stay in memory) with transport, fixture or
other destination, and the first matched packet's capture time relative to
each mutation, so the phase comes from the packet time; and the capture's
aggregate counters as a cross-check. Whether a straddling probe may be
graded by its outcome plus a receipt from the reported server is decided
only once those diagnostics can tell a successful two-server lookup from a
failed or ambiguous one.

**Third run (2026-11-25, at `38f915a`, with per-lookup diagnostics, macOS
build `26B131`).** The batch, both case cleanup verifies and the independent
overall verify passed, and both diagnostics headers reported complete
observations with no drops, uninspectable packets or unattributable TCP.

- `replacementChangedServer`: `replacementSeamless`, for the sampled
  transitions only. Both held probes, around B's add and A's removal, were
  answered through A (receipts at `first` only, outcome `firstAnswer`), a
  fresh receipt-backed B answer followed A's verified absence, and the
  capture recorded no matching physical exposure.
- `replacementReadinessFails`: `readinessFailureExposed`. The capture
  recorded one UDP question for cadence probe 0 to a non-fixture
  destination, about 40 ms after A was published and before B's route
  withdrawal (exposure phase: shortly after initial publication, not the
  readiness step). The same lookup later reached A and returned
  `firstAnswer`. The case verdict stays exposed; it does not imply that B's
  withdrawal caused the exposure.

Interpretation, scoped to this run: an exposure was observed shortly after
the initial publication of A. The destination class does not identify the
system default resolver, and one packet does not establish the duration or
cause of the window; the second run's exposure remains unattributed. The
next measurement tests whether fresh names still reach a physical
destination after the first receipt-backed fixture answer, to assess whether
that answer is a useful readiness marker. Waiting for it cannot protect
lookups issued earlier, since this run shows a lookup reaching both paths
and still answering through A.

**Cleanup.** Every key, guard and owned route is journaled in the case
manifest before it is created. Cleanup removes keys first, verifies each
absent, then removes guards and routes, and the case cleanup verify and the
overall verify must pass. A key that cannot be proven absent keeps its guard,
and the case stops before the next one.

### Measurement 15: the first answer as a readiness marker (design)

Status: implemented as the `publication-marker` batch; first run recorded below. Measurement 14's third run saw a
matching question leave on the physical path about 40 ms after a first
product-shaped publication, while the same lookup still answered through
the fixture. Measurement 15 asks whether the first receipt-backed fixture
answer after a publication is a useful readiness marker: do fresh names
still leave physically after it? A quiet result applies only to the sampled
post-marker lookups. Exposure before the marker stays a separate, reported
finding about initial publication.

**Pilot scope.** IPv4, UDP and TCP questions, `getaddrinfo` only, the plain
product-shaped entry for the first server, its guard (`198.51.100.52/31`)
installed before the add, and the measurement 14 machinery: one fixture
tunnel with the owned `/32`, the replacement responder with per-nonce
receipts, one continuous capture tracking every nonce, both controls inside
it before any publication, child-side lookup times and per-lookup
diagnostics.

**Cases.** Three repetitions as separate cases in one user-run batch
(`publicationMarker1` to `publicationMarker3`), each with a fresh key, a
fresh case nonce (so a fresh match domain) and fresh query nonces. Each
case's cleanup and baseline are verified before the next starts, so no
earlier rendering of the same domain can carry over. These are repetitions
on one host; each result is reported beside the batch summary.

**Probes.** The fixed 250 ms cadence with at most two lookups in flight, as in
measurement 14, starting before the add so one probe is in flight across
it. Up to 10 s after the add is allowed to establish the marker; the
observation window is then a fixed 10 s after the primary marker, so a late
marker never shortens it. The capture keeps running through the probe drain
and key cleanup. The actual gaps between probe starts are reported. A probe
counts as spanning the add only if its child interval shows it; a missed
span limits the add-transition evidence but leaves the post-marker test
usable. A faster burst is added only if the pilot
shows spare capacity and finer timing would change a decision.

**Markers.** The primary marker is the child completion time of the first
receipt-backed `first` answer from a fresh probe that started after the add
returned and after A's exact key and rendering were verified. The secondary
marker is the second consecutive such answer, recorded in the same run
without changing the schedule.

**Grading per case.**
- `markerQuiet` (observed): the primary marker was established within 10 s
  of the add; at least six successful, receipt-backed fresh probes started in
  the 10 s window after it, with at least one started in each third of that
  window; none of them had a matching physical question; and the capture,
  controls and cleanup were valid.
- `markerExposed` (observed): on valid capture, any probe started after the
  primary marker had a matching physical question (UDP or TCP, fixture or
  other destination).
- `markerInconclusive` otherwise: no marker, too few or badly spread
  qualifying probes, or invalid capture, controls or cleanup.

**Reported separately, never graded.** Exposure of probes started before the
marker (count, first and last observed packet times relative to the add),
and, among them, packets captured after the marker from probes started
before it, since they matter to a connect path even though they fall
outside the fresh-name test. Post-marker placement uses UDP packet times
only; matching TCP questions are attributed to their probe but carry no
time, so for that count their timing is reported as unavailable unless the
TCP reducer gains reliable timestamps. (The primary test does not need
packet times: it uses each probe's start.) The same per-case result for the secondary
marker. First and last observed times do not bound the duration of any
publication window.

**Cleanup.** As in measurement 14: the key is removed and proven absent, then
the guard, route and tunnel leave through supervisor cleanup, whose verify
gates the verdict, which is graded only after it.

**Implementation.**
- **Bounds.** Measurement 15 raises the probe bound to 100, the responder's
  armed names to 128 and the capture's tracked names to 160. Measurement 14
  keeps 60, 64 and 128.
- **Probe schedule.** Probing runs 1 s before the add. After key and
  rendering verification it continues until the primary marker or the 10 s
  deadline. It then runs the fixed window after the primary marker, extended
  to cover a secondary marker by at most 1 s.
- **Worker report.** The worker sends the facts and per-probe packet times
  as `markerContext` chunks: at most five, 24 probes each. Each probe row
  holds its earliest four matching UDP packet times plus its latest one.
  All times are bounded on decode. The supervisor reassembles the chunks in
  strict order and refuses anything else.
- **Verdicts.** After supervisor cleanup the session prints a
  `markerSummary` record (both windows, the ungraded report and the probe
  start gaps). It then emits `markerPrimaryVerdict` and
  `markerSecondaryVerdict`. A failed cleanup still emits them, so exposure
  survives, but never as quiet.

**First run (macOS 26B131, three cases).** Every case passed supervisor
cleanup, and overall verification restored the baseline.

| case | add to primary marker | primary | secondary | probes | successful in window |
|---|---|---|---|---|---|
| publicationMarker1 | 116 ms | markerQuiet | markerQuiet | 39 | 32 |
| publicationMarker2 | 177 ms | markerQuiet | markerQuiet | 40 | 33 |
| publicationMarker3 | 141 ms | markerQuiet | markerQuiet | 40 | 33 |

- **Validity.** Capture, controls and cleanup were valid in every case.
  Every window was covered, with probes in all three thirds. No exposed
  probe had an unknown placement.
- **Key verification.** The exact key, the rendering and the guard were
  verified 17 to 34 ms after the add returned, on the first check.
- **Exposure.** Each case had four exposed probes, all started before the
  add. Their matching UDP packets fell from about 990 ms to between
  130 and 180 ms before the add returned. No matching packet came after the add, so there
  were no late emissions. No TCP question matched.
- **Probe spacing.** The median gap between probe starts was about 300 ms
  (minimum 261 ms, maximum 334 ms), slower than the 250 ms cadence. No probe
  was in flight across the add, which took about 5 ms. The add transition
  itself is therefore unsampled, as the design allows.
- **Scope.** A quiet result covers only the sampled post-marker lookups on
  this host. Measurement 14's exposure about 40 ms after a publication did
  not recur here. This run cannot say whether that was because of timing,
  because no probe was in flight across the add.

### Measurement 16: the DNS configured checkpoint as the readiness boundary (design)

Status: implemented as the `configured-boundary` batch; first run recorded below.
Measurement 15 sampled quiet windows after the first fixture answer, and
measurement 14 saw one matching physical query after a publication. Neither
used the offline "DNS configured" checkpoint as the boundary. Measurement 16
asks when that checkpoint first passes after an add, and whether matching
names leave on the physical path after it. Its add-to-boundary times are a
starting point for a deadline proposal, not a production upper bound.

**Scope.** Measurement 15's fixture and cadence: IPv4, UDP and TCP
questions, `getaddrinfo` only, the plain product-shaped entry for the first
server, its guard (`198.51.100.52/31`) installed before the add, one fixture
tunnel with the owned `/32`, the replacement responder with per-nonce
receipts, one continuous capture, and both controls before any publication.
Three cases (`configuredBoundary1` to `configuredBoundary3`), each with a
fresh key, case nonce and query nonces. The first publication is unchanged.

**Checkpoint polls.** One poll in flight, on its own thread so capture and
probes keep being serviced. Each poll reads the exact key, the strict
resolver dump (`/usr/sbin/scutil --dns`, read to EOF within the remaining
budget and at most five seconds, exit zero, at most 1 MiB, then the strict
reader), the kernel's route for the server and a complete IPv4 route dump for
the guard, and evaluates the checkpoint. A read that fails, or a poll that
ends past its deadline (the earlier of five seconds and the phase's end), is
a failed poll. Poll starts are at least 50 ms apart until the checkpoint first
passes and 250 ms apart after it. Each poll records its start, end and
outcome (configured, the reasons it is not, or failed), up to 320 polls.

**Boundaries.** The primary boundary is the end of the first configured poll
after the add; the secondary is the end of the second of the first two
consecutive configured polls. Both are graded the same way on their own
window. The same reads also give measurement 15's own verification (exact
key, its lenient rendering match and the guard), which gates measurement
15's first-answer marker for comparison only.

**Probes.** Measurement 15's 250 ms cadence with at most two lookups in
flight, from 1 s before the add, plus one probe reserved just before the add.
The add counts as sampled only when a probe's measured interval brackets it
(start at or before the add began, end after it returned); otherwise the add
transition stays unanswered and the post-boundary verdict stands. Probing
and polling continue past the later boundary's window and its end check;
capture runs through the drain and key cleanup.

**Grading per boundary**, window `(boundary, boundary + 10 s]`:
- `configuredExposed` (observed): on valid capture, a probe started in the
  window had a matching physical question, whatever the checkpoint did.
- `configuredQuiet` (observed): the boundary within 10 s of the add;
  measurement 15's coverage (at least six successful receipt-backed probes,
  one in each third, the window covered, no exposed probe of unknown
  placement); the checkpoint held across the window (every follow-up poll
  configured, a configured end check starting at or after the window's end,
  one in-order poll trace, and no gap between poll starts, nor end-check
  duration, above 1 s); and valid capture, controls and cleanup.
- `configuredInconclusive` otherwise. A missing secondary window leaves the
  secondary verdict inconclusive and the primary one standing.

**Reported, never graded.** Add-to-boundary time, polls to the boundary, the
reasons and failed polls before it, poll gaps before and after it, whether
the add was sampled and whether that probe was exposed, the signed delta
from the boundary to measurement 15's marker, and measurement 15's exposure
report around the boundary (pre-boundary exposure, late emissions and
observed packet times).

**Transport and verdicts.** The worker sends the facts, probe rows (20 per
chunk, each with its destination counts since measurement 17) and polls
(64 per chunk) as `boundaryContext` chunks; the supervisor reassembles them in strict order. After supervisor cleanup the session
prints a `boundarySummary` record, then `boundaryPrimaryVerdict` and
`boundarySecondaryVerdict`. A failed cleanup still emits them, never as
quiet.

**First run (2026-11-25, at `9a4f82e`, macOS 26B131, three cases).** Every
case passed supervisor cleanup, and overall and independent verification
restored the baseline.

| case | add to primary | add to secondary | primary | secondary | probes | successful in primary / secondary window |
|---|---|---|---|---|---|---|
| configuredBoundary1 | 40.8 ms | 67.1 ms | configuredExposed | configuredQuiet | 46 | 41 / 39 |
| configuredBoundary2 | 22.7 ms | 66.5 ms | configuredExposed | configuredQuiet | 46 | 41 / 39 |
| configuredBoundary3 | 21.8 ms | 66.3 ms | configuredExposed | configuredQuiet | 46 | 40 / 39 |

Times are from the add's return.

- **Validity.** Capture, controls and cleanup were valid in every case, with
  no dropped or uninspectable packets. Every window was covered, with probes
  in all three thirds and no exposed probe of unknown placement.
- **Checkpoint.** The first poll began within 0.4 ms of the add's return and
  already passed. The full poll took 21.7 to 40.5 ms. No poll
  failed and no poll reported a reason. Every follow-up poll and end check
  passed, with poll gaps of at most 265 ms after the boundary.
- **Exposure after the primary boundary.** Five probes (one, two and two)
  started 3.0 to 14.2 ms after the primary boundary and had a matching
  physical UDP question 7.6 to 17.8 ms after it. Four of the five also
  received a fixture answer, so a fixture answer alone does not rule out a
  physical query for that lookup. No TCP question matched.
- **Secondary window.** No probe started after the secondary boundary was
  exposed in any case, across 39 successful receipt-backed probes per case
  over 10 s; all follow-up polls and the end check passed.
- **Before the add.** Each case had four exposed probes started before the
  add, as expected without a published entry. No measured probe interval
  bracketed the add (1.6 to 6.9 ms), so the add transition stayed unsampled.
- **Probe spacing.** The median gap between probe starts was about 253 ms
  (maximum 272 ms).
- **What it establishes.** A single passing checkpoint is not a sufficient
  readiness boundary: physical questions for the scoped names can overlap it
  by tens of milliseconds. The run does not establish the cause or the bound
  of that overlap. The probe rows record exposure and UDP times but not the
  physical destination class, so they cannot say whether the leaked queries
  were aimed at the guarded fixture server or at another resolver.
- **Scope.** The quiet secondary windows cover only the sampled lookups on
  this host. The 66 to 67 ms to the second pass describes this run's poll
  schedule, not a production upper bound.
- **Next.** Test a prespecified two-pass rule with an enforced minimum
  separation between passes, with fresh probes between and after them, and
  carry measurement 14's fixture-versus-other destination counters into the
  probe rows. A fixed delay after the first pass can be compared separately.
  Repeat the candidate before proposing a deadline.

### Measurement 17: a separated two-pass rule as the readiness boundary (design)

Status: implemented as the `readiness-boundary` batch; first run recorded below.
Measurement 16 found that a single passing checkpoint is not a sufficient
readiness boundary: matching physical questions overlapped it by up to
17.8 ms, while the second consecutive pass was quiet. Measurement 17 tests
one prespecified candidate rule. The 100 ms separation is a hypothesis
under test, not a validated safety margin.

**Scope.** Measurement 16's lane, fixture, guard, probe cadence, controls,
polls and grading, with five cases (`readinessBoundary1` to
`readinessBoundary5`), each with a fresh key, case nonce and query nonces.

**Readiness rule.** Over the polls after the add, a run starts at a
configured poll, its anchor. A poll that is not configured (not configured
or failed) breaks the run, and so does a gap above 250 ms between
consecutive poll starts; a configured poll that breaks a run on a gap
anchors the next one. Readiness is the end of the first configured poll in
an unbroken run that starts at least 100 ms after the anchor ended, and
that ends within 10 s of the add; a later confirmation is no readiness. Polls
start at least 50 ms apart until readiness, or until the 10 s deadline
without it, and 250 ms apart after.

**Fresh probes.** Measurement 16's 250 ms cadence stays the baseline. The
worker also reserves one fresh probe while a run's anchor is open and one
in the 250 ms after readiness, retrying while each interval is open and
both lookup slots are busy. A denser burst would change resolver load during the interval being
measured, so it is left to a separate variant.

**Destinations.** Each probe row carries its matching physical UDP and TCP
question counts by destination: one of the fixture's server addresses, or
any other address. The second class does not identify the system resolver.

**Grading.** The primary boundary (the first pass) and readiness are each
graded with measurement 16's rules on their own 10 s window, as
`boundaryPrimaryVerdict` and `boundaryReadinessVerdict`, using the
configured observations. Without readiness the readiness verdict is
inconclusive and the primary one stands. A quiet readiness verdict also
needs a measured probe start between the anchor and readiness and one in
the 250 ms after readiness; without both it is inconclusive, while exposure
in its window still stands.

**Reported, never graded.** Measurement 16's report, plus the anchor, the
runs broken before readiness, the add-to-readiness, anchor-to-readiness and
primary-to-readiness times, the probes with a measured start between the
anchor and readiness and in the 250 ms after readiness (with how many were
exposed, and whether both intervals were covered), destination totals for probes started up to the primary boundary,
between it and readiness, after readiness and without a measured start,
and measurement 15's exposure report around readiness. That report keeps
late packets from probes started before readiness apart from exposure on
probes started after it, and gives the first and last observed exposure
times.

**Transport.** As measurement 16, with 20 probe rows per chunk so each
row's destination counts fit the frame. The summary record carries the
primary and readiness results and the readiness report; measurement 16's
summary carries its secondary result instead.

**What it can show.** Five quiet readiness windows would support the
candidate under the tested conditions on this host. A production deadline
needs broader evidence.

**First run (2026-11-25, at `1f8536d`, macOS 26B131, five cases).** Every
case passed supervisor cleanup, and overall and independent verification
restored the baseline.

| case | add to primary | add to readiness | anchor to readiness | primary | readiness | exposed between passes |
|---|---|---|---|---|---|---|
| readinessBoundary1 | 39.7 ms | 176.4 ms | 136.7 ms | configuredQuiet | configuredQuiet | 0 |
| readinessBoundary2 | 33.8 ms | 179.0 ms | 145.2 ms | configuredExposed | configuredQuiet | 1 |
| readinessBoundary3 | 28.6 ms | 173.9 ms | 145.2 ms | configuredExposed | configuredQuiet | 1 |
| readinessBoundary4 | 31.1 ms | 179.1 ms | 147.9 ms | configuredExposed | configuredQuiet | 1 |
| readinessBoundary5 | 35.8 ms | 175.1 ms | 139.2 ms | configuredExposed | configuredQuiet | 2 |

Times are from the add's return.

- **Validity.** Capture, controls and cleanup were valid in every case. Every
  readiness window was covered, with 40 or 41 successful receipt-backed
  probes, probes in all three thirds and no exposed probe of unknown
  placement. All follow-up polls and the end check passed, with poll gaps of
  at most 257 ms after readiness.
- **Rule.** No run was broken before readiness. Every case had three probes
  with a measured start between the anchor and readiness and two in the
  250 ms after readiness, so both intervals were covered.
- **Exposure.** The first-pass window was exposed in four of five cases,
  replicating measurement 16. No probe started after readiness was exposed,
  and no matching UDP packet from an earlier probe was captured after
  readiness. The last observed matching packet was 45.8 ms after the add
  returned. No TCP question matched.
- **Destinations.** All five post-first-pass matching physical questions
  were UDP to non-fixture addresses. No matching physical question to a
  fixture address was observed. The capture does not identify the resolver
  at the other destination or establish why it received the query. Each
  case also had four exposed probes started before the add, each with one
  matching UDP question to a non-fixture address. The exposed probes after
  the first pass started 33.5 to 43.1 ms after the add returned.
- **Before the add.** No measured probe interval bracketed the add, so the
  add transition stayed unsampled.
- **Probe spacing.** The median gap between probe starts was about 253 ms
  (maximum 290 ms).
- **What it establishes.** The five cases support the separated two-pass
  rule as a candidate readiness boundary under the tested conditions on
  this host. The add-to-readiness times describe this host and poll
  schedule; they establish neither a minimum safe wait nor a production
  upper bound. Established-stream confinement remains open.

**API extension (design, 2026-11-26).** The narrower **New lookups
protected** label needs this rule quiet for every system API it covers, on
one host. The `readiness-boundary` batch now runs each of its five cases
under `getaddrinfo`, `dscacheutil` and `multiResolver` (`bindBypass` does
not use the system resolver). Within a case, the probes and both
pre-publication controls use that case's API; the controls are graded from
the capture as before (the unmatched control's physical query and the
unpublished control's physical match), so a missing control prevents a
quiet verdict, while valid observed exposure still counts. Each probe's query carries its own
nonce, so its answer, its fixture receipt and any physical copy are tied to
it whatever the API. The two-pass rule, the early probe coverage and the
full observation window are unchanged, so the results stay comparable with
the first run; `getaddrinfo` is rerun beside the other two so all three
share one verified interception state. Measurement 16 stays on
`getaddrinfo`.

**API extension result (2026-11-26, run at 0835169).** The run covered all
fifteen case-method pairs and passed cleanup verification. Over the whole
run window, the socket-filter extension's log recorded no accepted flow.

| API | Readiness | Primary | Primary to readiness |
|---|---|---|---|
| `getaddrinfo` | quiet 5/5 | quiet 1, exposed 4 | 126 to 151 ms |
| `multiResolver` | quiet 5/5 | quiet 1, exposed 4 | 139 to 151 ms |
| `dscacheutil` | inconclusive 5/5 | inconclusive 5/5 | 148 to 164 ms |

For `getaddrinfo` and `multiResolver`, every quiet readiness verdict had
early coverage. No probe that started after readiness was exposed, no
matching physical question followed readiness, and no run was reset. The
`dscacheutil` results are invalid because of a harness defect, not a
resolver observation. The lane takes a probe's interval from the lookup
client's reply, and `dscacheutil`, spawned directly, sends none. Every
completed `dscacheutil` probe was therefore recorded as failed with an
unmeasured start, so no window could count a successful probe. Its 29
exposed probes all certainly started at or before readiness; nine of them
straddled the primary boundary, so their side of it is unknown. This run leaves `dscacheutil`
readiness undetermined.

**Bounded `dscacheutil` starts (design, 2026-11-26).** A completed
`dscacheutil` probe now keeps its outcome. Its start lies between the
scheduler's pre-spawn time and the observed completion, and the
nonce-matched fixture receipt still decides its answer. The completion is
kept as the upper bound on the start, not as the probe's end, so a bounded
answer never sets a marker. A bounded probe counts toward the window, a
third, or the early-coverage intervals only when its whole range lies
inside it; a destination group gets it only on the same terms. Early
coverage needs a lookup that certainly began: a measured start or a
bounded answer, never a child bounded only by its stop. A missing
interval from any other API remains missing evidence. The exposure rule is
unchanged: an exposed probe whose possible start straddles a boundary
prevents a quiet verdict. The batch is rerun under all three APIs so they
share one verified interception state.

**API extension rerun (2026-11-26, run at 451a7e6).** The run covered all
fifteen case-method pairs and passed cleanup verification. Over the whole
run window, the socket-filter extension's log recorded no accepted flow.

| API | Readiness | Primary | Primary to readiness |
|---|---|---|---|
| `getaddrinfo` | quiet 5/5 | quiet 1, exposed 4 | 139 to 153 ms |
| `dscacheutil` | quiet 5/5 | inconclusive 5/5 | 143 to 149 ms |
| `multiResolver` | quiet 5/5 | exposed 5/5 | 133 to 152 ms |

- **Readiness.** Every quiet readiness verdict had early coverage, 40 or
  41 successful probes and all three thirds. No probe placed after
  readiness was exposed, no matching physical question followed
  readiness, no late UDP emission was counted, and no run was reset.
- **`dscacheutil`.** All 245 probes completed with bounded starts, with
  bounds 32 to 113 ms wide (median 45 ms). Its primary verdicts are
  inconclusive because, in each case, two exposed probes had possible
  starts straddling the primary boundary. Those probes certainly started
  before readiness, and their physical questions are counted as unplaced.
- **What it establishes.** Under the tested conditions on this host, the
  separated two-pass rule is a candidate readiness boundary for all three
  system APIs. As before, the timings describe this host and poll schedule
  and set no minimum or production wait. Established-stream confinement
  remains open.

### Measurement 18: the two-pass rule on the production path (design)

Status: built as the route-slice lane's `production-readiness` batch
(2026-12-22); not yet run. The implementation notes follow the design
below. Measurement 17 found
the separated two-pass rule quiet on this host for `getaddrinfo`,
`dscacheutil` and `multiResolver`, but behind the spike lane's own
publisher. The route-slice helper's `ResolverLifecycle` now implements the
same rule (100 ms separation, 250 ms maximum gap, 10 s deadline from the
add's return). Measurement 18 asks whether the shipped code path gives the
same result. It changes nothing in the helper.

**Three claims, kept apart.**

- *Fixture delivery* (the D3b and D4 checks): a matching query reached the
  tunnel's resolver, shown by its nonce receipt. It says nothing about the
  physical path.
- *Readiness on the production path* (this measurement): for one
  publication, from its readiness instant onward and while the entry stays
  verified, no question for a match domain leaves the physical interface.
- *Established-stream confinement* (measurement 12e): held connections
  across faults. Not measured here; it stays open.

**Readiness instant and the observed label.** R is the end of the
confirming poll of the first separated two-pass run that ends within 10 s
of the add's return, as the shipped lifecycle computes it for the current
publication. The driver sets R inside its step and publishes the status
label afterwards, so the label can lag R. The lane does not export R. It
samples `engine.status` every 10 ms, each sample pinned to the same lease,
attempt and publication. L is the start of the last sample not showing
`configured`, and C is the end of the first sample showing it. [L, C]
brackets when the label became observable, not R itself. Then R <= C
holds, but L < R does not.

**Placement.** C is the conservative boundary. A lookup whose possible
start is at or after C is a fresh post-readiness lookup. Nothing before C
can be assigned to the disclosed initial-publication interval, since
there is no lower bound on R. Lookups and packets before C are reported as
unassigned, and they never make a case exposed or quiet. A missed deadline
(no `configured`, then withdrawal) is no readiness, and the case is
inconclusive.

**Clock alignment.** Status samples and probe starts use the lane's
monotonic clock (`CLOCK_MONOTONIC_RAW`). Building the batch starts by
checking whether this macOS build's BPF can stamp packets on a monotonic
clock. If a verified mode exists, the capture uses it and packet times need
no mapping. Otherwise capture timestamps are wall time, and the case
assumes the wall clock moves with the monotonic clock. That assumption is
checked, not trusted: while the capture runs, the lane reads a clock pair
(the existing `NetworkSpikeClockPair`) every 100 ms. Each packet time maps
to the monotonic clock through the pairs on either side of it. Its error
bound is the wider of the two pair reads plus the change in the
wall-minus-monotonic offset between them. The case is inconclusive if any
of these occurs:

- the offset between consecutive pairs changes by more than 1 ms (a step,
  a reversal or a slew);
- a gap between consecutive pairs is above 250 ms;
- a packet falls outside the sampled span.

Packet times are placed as intervals widened by their bound, so a packet
whose interval reaches C counts as at or after C.

**Egress paths.** The preflight lists every interface that is up and has
an address, apart from loopback and the helper's own tunnels. A run with
another VPN or tunnel interface present is refused, as the lanes already
do. The capture runs on every listed interface, both families. A routing
socket watches the whole case for:

- an interface coming up;
- an address being added;
- a new interface;
- a route change whose gateway or interface is not a captured interface.

The lane also lists the interfaces again at the end of the case. The case
cannot be quiet, and is inconclusive, if any of these occurs:

- such an event;
- a mismatch between the end inventory and the start inventory;
- an interface that could not be captured;
- a capture that stopped early or reported a drop;
- a routing-socket overflow, which would leave a gap in the monitoring.

**Evidence.** Each probe asks a fresh nonce name under the fixture's match
domain, through `getaddrinfo`, `dscacheutil` (with measurement 17's bounded
starts) or `multiResolver`, on measurement 17's 250 ms cadence until C, then
every 200 ms from C, which gives 50 ticks for the 40 probes the grade needs.
Ticks are fixed, so a late start does not delay later ones; a tick that passes
without a start is skipped and counted, never made up. BPF on the
listed egress interfaces counts UDP and TCP port-53 questions whose name
carries a probe's nonce, to any destination, on IPv4 and IPv6.
Each case first runs two controls before publication:

1. A name outside every match domain must be seen physically. This shows
   the capture and the API path work.
2. The match-domain name with no entry published must be seen physically.
   This shows the name would leak without the entry.

A missing control makes the case inconclusive. The run's preflight
verifies port-53 interception absent: third-party DNS proxies off, and the
socket-filter log showing no accepted flow. Encrypted DNS (port 853 and
DoH) is out of scope.

**Grading, per case.**

- *Exposed*: a fresh post-readiness lookup with a matching physical
  question, or a matching packet wholly after C.
- *Quiet*: needs all of these.
  - No exposure.
  - No matching physical packet whose time interval reaches C or later,
    whichever probe it belongs to. A late packet from a lookup that started
    earlier is reported apart from fresh-lookup exposure.
  - The first definitely placed post-readiness probe starts within 250 ms
    after C.
  - A full 10 s window from C, with at least 40 successful placed probes
    spread across all three thirds.
  - Configured status samples through that window with no pause above 50 ms,
    ending with the first sample that ends at or after the window's end. That
    closing sample may start after the window; it must follow the previous
    one within the same limit and still show configured. A `coverage` record
    gives the pauses and probe counts; it sets no verdict.
  - A matching fixture receipt for every probe counted toward quiet.
  - Valid controls, egress capture complete and monitored for the whole
    case, every packet's mapping bounded within 1 ms with no clock
    discontinuity, and a clean cleanup.
- *Inconclusive*: anything else.

The report also gives L, C, add-to-C, lookups and packets before C
(unassigned), each lookup whose possible start straddles C, late packets
by destination class, and the mapping bound.

**Invalidation (observation).** One case per API forces a readback drift
after C (the D3c `dns-readback-drift` mechanism). It records the time from
the fault to the first sample that no longer shows `configured`, and any
matching physical question in that interval. The shipped driver re-reads
authorization and the entry every 15 s once configured, and does not watch
guards or server routes. So the latency measured here describes that
schedule; it sets no requirement. The broader invalidation contract
(guards, server routes, interface changes, store and configd restarts,
monitor health, and invalidation never reopening the disclosed interval)
remains pending design.

As built, this is a separate opt-in batch, `invalidation-drift:<api>[,...]`,
one case per API, so its fault cannot touch a readiness case's evidence or
share its capture budget. Each case runs the readiness case's preflight,
interception check, egress sampler and controls, connects, and waits for C.
It then applies D3c's exact-key checks and removes only the publication's
key, bracketing the removal as F. Fixture lookups run every 250 ms from
just after F until the first non-configured sample plus 1 s, or 35 s.

- *Latency.* A configured sample must end by the start of F on the pinned
  lease and attempt. The change lies after the last configured sample
  starts and by the first non-configured sample's end; the report gives
  that bracket from F. A first non-configured sample overlapping F is
  reported as such, with no latency. Only replies completed within 35 s
  of F's start count. A status hole above 50 ms between F and the change,
  no configured sample before F, or refused status samples leave it
  unknown; no change is reported as unobserved only when the samples
  reach the 35 s cutoff.
- *Questions.* Each matched physical question from these lookups is placed
  against the interval from F's start to the first non-configured sample's
  end (or the 35 s deadline): wholly inside, crossing a boundary, wholly
  after, wholly before, or untimed (no verified clock, or a latency the
  samples could not place). Untimed questions keep their actual count, UDP
  and TCP alike. Any such question gets its own `drift-exposed` line with
  these counts, whatever the status samples showed.
- *Result.* The case reports `observed` with the latency, the first
  non-configured DNS state from the same reply the latency used, the
  probe count and any
  incomplete evidence. Neither line sets the exit status; a lookup child
  not reaped, a failed sampler stop, or D3c's teardown checks (no residue,
  engine-free journal, protected routes as found) still fail the run.

**What it can show.** Five quiet cases per API would be candidate evidence
on the production path, scoped to this host and its macOS build. It would
not accept production readiness, enable real-profile publication, or
satisfy the two environments **DNS protected** needs.

**Delivery.** A route-slice lane batch, `production-readiness`. It reuses
the spike lane's capture, lookup client and grading. It drives the
route-slice helper with the approval that the D3 lane case uses. Until
2027-01-01 that was the fixture activation, which set no host route for the
address beside the DNS server; the helper now sets one and checks the path to
both addresses in each readiness poll and each 15-second check. Times from
before and after that change are not comparable. It joins the pending combined
user session.

**As built.** These choices settle what the design left open.

- *Clock.* BPF on this macOS build stamps packets with wall time only, so
  every packet time is mapped through the clock track. The lane samples
  the clock pair every 100 ms from before the capture opens until after
  its final drain, and the track must span that whole interval.
- *Markers.* The mapping is checked against the lane's own traffic: a
  marker question for a fresh name under the fixture domain, sent over
  UDP to the physical control address (`203.0.113.56`, a documentation
  address nothing answers) every 3 s and once after teardown. Its bracket
  runs from just before the send to the capture read that returned its
  frame, at most 50 ms wide. A marker counts only for one question, sent
  to that address and seen on the capture handle of the interface its
  route selected, whose mapped time meets the bracket. A final marker
  not read within 5 s prevents quiet. At least two markers, all valid, are needed.
  The markers are synthetic traffic to a fixed public destination.
- *Controls.* Both pre-publication controls run through the graded API
  and the host's own resolver; there is no replacement resolver. Each has
  its own fresh nonce, registered with the capture first; the lookup must
  reach an outcome before its deadline, and a physical question carrying
  that nonce must map, through the verified clock, into the lookup's
  interval (up to a second after it ends). The unmatched control runs again after teardown, to
  show the capture still works at the end. Each control's lookup child
  must be confirmed reaped, or the case's cleanup fails. The controls
  deliberately query the host resolver, so their questions leave the
  physical interface.
- *Capacity.* One capture tracks 160 names: 27 are kept for the controls
  and markers, which leaves 133 probes. The readiness case keeps 52 of them
  for the ticks from C on, so a late C still gets its whole window. Its wall
  limit stays 33.25 s from the first probe.
- *Status samples.* The agent samples at high priority with timer
  coalescing off. The 50 ms limit between samples does not change: a longer
  pause still makes the case inconclusive.
- *Fixture answers.* The fixture answers an A question for a nonce name
  with its fixed address, and an AAAA question for the same name with an
  authoritative empty answer. Only the A answer is a receipt. A client that
  asks for both otherwise waits for the missing AAAA reply.
- *Destinations.* Each matched question is classed by destination: the
  batch's fixture server, the older spike fixture servers, other, or
  unknown when a name went to more than one. The class is reported; any
  class counts as exposure.
- *Preflight.* Another tunnel counts when an up, non-loopback interface
  that is point-to-point or has a tunnel name holds an IPv4 address or a
  non-link-local IPv6 address (macOS keeps its own tunnels with
  link-local addresses only). The IPv4 and IPv6 default routes, every
  resolver in the DNS configuration (scoped resolvers within their
  interface) and the marker destination must select a captured interface,
  before the case and again after teardown. A local DNS forwarder on the
  loopback interface fails this check, so it must be stopped first. The
  preflight, the interception check and the controls all run before the
  case activates anything or starts an agent; a refusal there reports the
  case inconclusive and starts nothing.
- *Interception.* The lane runs the session broker's quiescence check
  itself, before the case and after the final drain, and both must pass
  with the same filters. The user's own shell reads its private
  allowlist once into a bounded snapshot, validates it with the lane's
  parser without root, and prints its digest, all before any sudo; those
  same bytes then reach the lane on standard input, which it reads with a
  size limit and a deadline. Root never opens the user's file. Without it
  the allowlist is empty.
- *Socket filter log.* The lane cannot read it. A case the lane grades
  quiet is reported as `quiet-pending-filter-log` with the capture's wall
  clock window and exits inconclusive (75). Only the session's check of
  the socket filter's log for exactly that window, showing coverage and
  no accepted flow, turns it into quiet. An exposed case stays exposed.
- *Evidence loss.* Any of these prevents quiet: uninspectable packets,
  incomplete TCP reassembly, a capture pass that left frames unread, an
  incomplete final drain, dropped packets, a routing-socket gap, overflow
  or event on an uncaptured path, a changed interface index or inventory,
  an uncaptured route, a changed interception result, a capture
  registration that failed, more than an hour of clock samples, more
  route events than the watch keeps, an unconfirmed control reap, or
  untrustworthy receipt or lookup evidence (then no probe counts as
  answered). None of these hides exposure the
  remaining evidence proves: an exposed case stays exposed.
- *Batch.* Each requested API runs as its own case and is graded; an
  exposed or inconclusive case moves on to the next. The batch's result is
  the worst of them (exposed, then inconclusive); any other failure stops
  it. A case whose journey failed but whose probes and sampler stopped
  cleanly is still graded for exposure: proven exposure is reported
  before the failure stops the batch. A failed cleanup stops the batch at
  once.
- *Launch.* `Scripts/print-privileged-lane-command.sh --route-slice-cases
  production-readiness:<api>[,...]` prints the commands.

## LAN prefix collisions (measurement 7b, design)

Run B ran this batch on 2026-12-01; the results are in PRD #4
(`prds/4-split-routing-and-scoped-dns.md`, "Measurement 7b").

Measurement 7 ran one order (tunnel route first) and one overlap (equal
/24 prefixes). The `lan-prefix-7b` batch repeats its fixture for both
orders and three overlaps, and samples each window several times. It is
IPv4 only and records observations; apart from fixture health, nothing in
it is graded.

The fixture is measurement 7's: one fixture tunnel with its host address
192.0.2.10, and two paired fake-Ethernet interfaces, the first of which
(the LAN) gets 192.0.2.20. The tunnel route is an owned, unscoped route on
the tunnel.

| Case | LAN address | Tunnel route | Order |
|---|---|---|---|
| `lanEqualAssignFirst` | 192.0.2.20/24 | 192.0.2.0/24 | address, then route |
| `lanEqualTunnelFirst` | 192.0.2.20/24 | 192.0.2.0/24 | route, then address (measurement 7) |
| `lanCoveringAssignFirst` | 192.0.2.20/25 | 192.0.2.0/24 | address, then route |
| `lanCoveringTunnelFirst` | 192.0.2.20/25 | 192.0.2.0/24 | route, then address |
| `lanSpecificAssignFirst` | 192.0.2.20/24 | 192.0.2.0/25 | address, then route |
| `lanSpecificTunnelFirst` | 192.0.2.20/24 | 192.0.2.0/25 | route, then address |

Each case runs these windows in order:

1. `beforeCollision`: one sample after the first resource exists.
2. `afterCollision`: samples after the second resource is added.
3. `afterWithdrawal`: samples after the owned tunnel route is removed.
4. `afterReassign`: measurement 7's final control. The LAN address is
   removed only while it is exactly the fixture address with the case's
   mask, its absence is verified, and it is re-added with the same mask.
   No other recovery is attempted.

The settle windows (2 and 3) take one sample at each offset in
`NetworkSpikeLANCollisionPlan.settleMilliseconds`, measured from the
window's transition on a monotonic clock: 0, 1, 3 and 10 s by default. To
sample another schedule, change that list and rebuild; it must be
nonempty, strictly increasing, end by 30 s and have at most eight
entries.

Each sample records, as in measurement 7, whether the LAN address is
present with the case's mask (only in windows where it should be), whether
the LAN's connected route is present, and an unscoped lookup and a lookup
scoped to the LAN interface for 192.0.2.30 (inside every tested prefix).
The record's elapsed time is the sample's measured offset. Its LAN context
adds the same two lookups for 192.0.2.130 (inside the /24, outside the
/25), the source address a UDP socket connected to each host would use
(the LAN address, the tunnel address, another address, or a failure; a
UDP connect sends no packet), each matching table row's prefix length
(24 or 25), and the scheduled and measured offsets. The evidence is route
and source selection only: no packet is sent to the LAN, so delivery stays
unmeasured. It may guide the M5 design, but it does not establish that the
LAN is reachable.

In the assign-first order the tunnel route is added the way the product
adds a route, and the kernel may refuse it, for example with `EEXIST`
when the LAN's connected route already holds the same key. A refusal is
recorded (`tunnelRouteRefused`, with its errno in the context) instead of
stopping the case. Only the kernel's own answer counts as a refusal: an
errno from a failed write of the request, or the error in its matching
reply. A short write or any other failure leaves the add's fate unknown,
stops the case and keeps the intent. Before the add, the key may hold rows only on the
fixture LAN interface; any other row refuses the add before an intent is
written. After a refusal the supervisor itself reads the key, and settles
the intent only when no row in it is on the tunnel and every row was
seen; otherwise the intent stays for guarded cleanup. The supervisor
accepts this settlement only in a `lan-prefix-7b` or `lan-prefix-7c` case
and only for that case's own tunnel prefixes; in any other case, or for any
other prefix, it is a protocol violation. The worker's add and its
withdrawal check apply the same per-case allowlist.
A refused route is not withdrawn, but the withdrawal window still samples.
After an applied route is withdrawn, the same complete-dump check (no row
of the key on the tunnel) must pass before the removal is acknowledged and
the withdrawal window samples; otherwise the case stops.

Cleanup and verification are those of the other cases: owned routes and
both fake interfaces are removed after the worker is reaped, and the
baseline is verified afterwards. Not covered: IPv6, real Wi-Fi or Ethernet
interfaces, DHCP-driven assignment, and any recovery other than the final
control.

## LAN split halves (measurement 7c)

The user ran this batch on 2026-12-11 at `5209271`; the results are in PRD #4
(`prds/4-split-routing-and-scoped-dns.md`, "Measurement 7c results"), which
also states its purpose and questions.

The `lan-prefix-7c` batch reuses measurement 7b's fixture, step loop,
windows and records. It adds the upper /25, 192.0.2.128/25 (native route id
13), so a tunnel prefix can be split into two halves, and a UDP delivery
probe in every sample. The upper /25 is admitted only in the three split
cases: the worker's add, the supervisor's settlement of a refused add and
the withdrawal check each refuse it in every other case.

| Case | LAN address | Tunnel routes | Order |
|---|---|---|---|
| `lanProbeTunnelControl` | none | 192.0.2.0/24 | route only |
| `lanProbeLANControl` | 192.0.2.20/24 | none | address only |
| `lanUnsplitAssignFirst` | 192.0.2.20/24 | 192.0.2.0/24 | address, then route |
| `lanUnsplitTunnelFirst` | 192.0.2.20/24 | 192.0.2.0/24 | route, then address |
| `lanSplitAssignFirst` | 192.0.2.20/24 | 192.0.2.0/25, 192.0.2.128/25 | address, then both halves |
| `lanSplitTunnelFirst` | 192.0.2.20/24 | 192.0.2.0/25, 192.0.2.128/25 | both halves, then address |
| `lanSplitExactChildTunnelFirst` | 192.0.2.20/25 | 192.0.2.0/25, 192.0.2.128/25 | both halves, then address |

Windows. The tunnel control samples `beforeCollision`, withdraws its route
and samples `afterWithdrawal`; the LAN control samples `beforeCollision`
only. The unsplit cases run 7b's windows. The split cases add both halves
back to back (lower, then upper; a refused half does not stop the other)
and replace 7b's withdrawal window with `afterLowerWithdrawal` and
`afterUpperWithdrawal`, each after its own verified withdrawal, before
`afterReassign`. The exact-child case's address may be refused under the
two halves; the status is recorded instead of stopping the case.

Each sample keeps 7b's records and context. Table rows now also mark the
upper /25 (`upperHalf`) and host entries for either fixed host
(`probeHost`), such as a cloned link-layer entry; the connected route is
still only the LAN's unmarked 192.0.2.0 row with the case's mask. The
context records the upper half's add status (`upperRouteStatus`).

Cold and warm paths. A host entry for an address (for example a clone left
on the LAN by an earlier send, lookup or connect) is more specific than
either tunnel half, so it decides that address's selection whatever the
halves do. The lane leaves such entries alone and keeps the cold
comparison apart from them:

- The fixed hosts 192.0.2.30 and 192.0.2.130 keep 7b's lookups and source
  selection. In 7c cases each sample lists, from its complete table dump,
  the fixed hosts that have a host entry (`fixedHostRows`); when 192.0.2.30
  has one, its selection records are inconclusive (warm-path evidence,
  kept in the context).
- Probes never use the fixed hosts. Each sample probes a fresh address in
  each half that the case has never sent to, looked up or connected to:
  192.0.2.40 onwards in the lower half and 192.0.2.168 onwards in the upper
  half, one per sample (pools 40-79 and 168-207). Immediately before each
  send a complete dump is read again; a host entry for the address marks
  the probe warm and its receipt inconclusive (also when the dump cannot be
  read). The connected route and both halves are still read from every
  sample's dump.

Probes. After the window's lookups, each sample sends one probe to its
lower-half address, then one to its upper-half address: a single UDP
datagram to port 7 from a fresh unscoped socket, carrying the echo payload
with a fresh nonce. Records use the method `insideProbe` (lower half) or
`outsideProbe` (upper half) and the window as the variant:

- `probeSkippedNoCoverage`: no send, because egress coverage was not
  established (below) or a probe address is a local address.
- `probeSkippedCaptureNotIntact`: no send, because the drain just before it
  found a capture not intact (an unreadable frame, a drop, or a handle that
  did not empty), or an earlier nonce on a watched interface (then also
  `probeEgressLeak`, and the case stops).
- `probeSkippedNotFixture`: no send, because the unscoped selection read
  immediately before it was not the fixture tunnel or LAN.
- `deliverySendFailed`: `sendto` failed; its errno is in the context.
- `probeSent`, then, after the case's closing window (below), one receipt
  record for its full 500 ms window (the lane never stops at the first
  receipt):
  - `deliveredTunnel`: the fixture tunnel's responder read the datagram
    (receive only, never answered);
  - `deliveredLAN`: the paired peer captured the datagram in a frame;
  - `lanARPObserved`: the peer captured an ARP request for the address
    from the LAN address. The stack tried neighbour resolution; this is not
    delivery;
  - `deliveryConflicting`: the tunnel and the LAN path (an ARP request or
    the frame) both saw the probe. Always inconclusive and never a control
    pass; the context keeps every receipt flag;
  - `deliveryNotObservedTunnel` or `deliveryNotObservedLAN`: no receipt,
    named by the pre-send path.
- `probeEgressLeak`: the probe's nonce, or any earlier nonce of the case,
  was captured on a watched non-fixture interface. The record is written
  (observed even when the fixture prerequisites failed), no further probe
  is sent, a half not yet probed in the window gets `probeSkippedAfterLeak`
  (in the context too), and the case fails after the window's context.
  Cleanup sends nothing.

After the case's last probe the lane observes one more full window. The
watched set must match the up, non-fixture interfaces when it opens, and
the inventory must be unchanged when it closes. A leak fails the case
(`probeEgressLeak`), and every held receipt is written as inconclusive.
Otherwise it records `probeFinalWindowClean`, or `probeFinalWindowNotClean`
(inconclusive) when coverage was not held, a capture was not intact, or a
late receipt arrived anywhere in the case: a peer datagram or fixture
tunnel receipt carrying a probe's nonce after its window, including one
first seen in a later probe's drain. Late ARP requests for an earlier
probe address are the stack retrying resolution: recorded, and allowed in
a clean close. Each probe's context counts what it saw for earlier probes
(`lateARP`, `lateReceipts`); its receipt disposition there is provisional.

Grading at the close. Receipt records are held until the closing window
and written only after it, so its verdict is authoritative; send, leak and
route-selection records are written as they happen. A receipt is observed
only when it was observed before the close (stable, intact captures, a
cold path, no conflict, a healthy fixture), the close was clean, and no
late receipt carried its nonce. The case-level control is graded from
those results.

Coverage. Before each probe the lane lists every up, non-loopback
interface it does not own (point-to-point ones included) from `getifaddrs`
and keeps an outbound capture open on each, filtered to UDP port 7 into the
fixture /24. Coverage is established only when every listed interface
has a working capture with a supported link decoder (Ethernet, raw, null or
loop). A second list after the probe must match the first, and every
capture (peer included) must drain intact with no drops; otherwise the
receipt is inconclusive. The two lists are snapshots, not continuous
monitoring: an interface that appears and disappears between them is
missed. Loopback is not captured; probes are sent only while no probe
address or fixed host is a local address. The session's DNS capture (`port 53`) cannot see
these probes and is no evidence of their containment. A route can still
change between the pre-send lookup and the send; the captures detect a
leak on a watched interface but cannot prevent one.

Controls. Each case's `beforeCollision` window holds one resource and
repeats the control for its path (tunnel first: `deliveredTunnel`; address
first: `lanARPObserved`), graded at the close; if it fails, that path's
receipts in the case are inconclusive. The two control cases publish `probeControlPassed`
or `probeControlFailed` after their closing window, and pass only when the
control window passed and the closing window was clean; a not-clean closing
window or a leak in a control case withdraws its pass. The session keeps
both verdicts: in a later split
case, a receipt for a path whose control case did not pass in the same
session (failed, inconclusive or not run) is printed as inconclusive.

Reading the LAN path. With nothing answering ARP on the peer, a probe
routed to the LAN ends at an ARP request, so this matrix expects
`lanARPObserved`, not `deliveredLAN`, on that path. Fresh addresses avoid
the stack's per-address ARP back-off as well as warm entries. Read each
probe with its pre-send selection in the context. No static neighbour
entry is used.

Captures are memory only: frames are classified at once and only counts
are kept. Cleanup and verification are 7b's. Not covered: IPv6, real
interfaces, DHCP, frame delivery to a LAN host, and product planner
behaviour.

## Search suppression key (lane only, design)

Run B ran this case on 2026-12-01: short names were not expanded, but the
match controls were inconclusive. Each returned `firstAnswer` and logged one
non-nonce DDR SVCB query rejected as `underscoreLabel`, counted as a
critical fixture reject; why it counted as critical, and whether a clean
rerun validates suppression, are uninvestigated. Suppression is not
established; see PRD #4, open question 3.

Measurement 3 (`implicitSearch`, `emptySearch`) found that with
`SearchDomains` omitted or empty, macOS still searched the match domain
and short names resolved through it. The `match-domains-nosearch` batch
runs `matchDomainsNoSearch`, the same shape as `implicitSearch` with one
addition: the published DNS entity also carries the undocumented
`SupplementalMatchDomainsNoSearch` key with value 1, beside
`SupplementalMatchDomains`. `SearchDomains` stays omitted. The key is not
part of the product contract and is used only in this lane.

The case publishes the entry, records whether the resolver is present and
whether `scutil --dns` lists the match domain as a search domain, then
looks up a short name (one label, the query nonce) with each of the four
methods. A positive answer from the fixture means the short name was still
expanded through the match domain. A final absolute-name lookup under the
same match domain (`matchControl`) shows whether the resolver itself
answers, so a failed short lookup is not read as suppression on its own.
All names are under `.test`; the server is a documentation address.

The `explicit-search` batch runs `explicitSearch`: the product's own entry,
first as it is and then with one addition, `SearchDomains` with a single
domain below its match domain. A second resolver answers for that lower
domain from another server. Full names prove that each server answers for its
own domain, before and after the change; a control that fails makes every
later answer of that method inconclusive. A short name then shows which
search domain macOS used: an answer of the second server means the explicit
one, an answer of the first one the match domain. A name outside both
domains, with and without the final dot, shows whether macOS also tries it
with a search domain added: neither resolver is for that name as it is, but
the fixture answers it with either domain added. The lookup's outcome and the
fixture's own count (`fixtureReceiptCount`, questions with the lookup's nonce)
are read separately: a count without an answer means that a question
arrived and the lookup still failed. The fixture also takes the name as it is,
and does not record which form arrived. So a question for the relative name,
with none for the absolute one asked right after it in the same state, is
consistent with a search; it does not prove it. A count of zero means only that none
reached the fixture, not that none was sent elsewhere.

`bindBypass` does not run, because it never added a search domain in
measurement 3. A control is asked again, at most twice, only when its window
was invalid; a valid window with another answer is a failed control. Every
lookup uses a fresh name. This decides how a user's own search domains can be
written. It has not run yet.

As with every DNS case, the host must have no other VPN, no encrypted DNS
and no port-53 proxy active. The user-operated launcher refuses a running
standalone VPN client or an active system VPN. Neither it nor the lane
detects or disables a third-party port-53 proxy, so the operator must check
that before the run.

## Root-session handoff checklist

1. Review and commit the candidate, then rebuild the desktop test lane at that
   named commit. Record the gate and non-root lane-control results separately
   from root evidence. Keep the build frozen throughout the user session.
2. Schedule downtime with the user. Before staging, the existing root-lane
   workflow must establish no registered/live installed helper, no occupied
   reserved engine identities and no fixture-address conflict. Non-root
   preparation does not establish or change these conditions. Do not stop a
   working VPN or remove its helper without separate user approval.
3. The user disconnects all VPN/point-to-point egress and disables Private
   Relay and encrypted DNS, then confirms the plain-DNS prompt. Keep a terminal
   available for recovery. No live profile, credential or account operations
   are needed by this measurement matrix.
4. Print `task privileged:network-spike:command`. Review its exact paths, then
   the user runs its staging line and `--network-spike` line in the same
   terminal. Preserve `lane_bin` and every per-case cleanup/verify command,
   plus the overall online-baseline verification command printed at startup.
   The printer does not execute any of those privileged lines.
5. Run the full matrix or explicitly select batches with `BATCHES=ID,...`
   when printing commands. The full online measurements 1-7 can take roughly two
   hours in the slowest matrix; measurements 9 to 14 (`confinement`, `trusted-confinement`, `guard-confinement`, `guard-withdrawal`, `tcp-working`, `guard-tcp`, `guard-tcp-detach`, `tcp-hold-healthy`, `guard-tcp-retry`, `guard-coexistence`, `guard-neighbour`, `guard-replacement`) add up to their
   own budgets. Review the printed selection record. At each
   selected offline/default-DNS prompt, explicitly choose run or skip. Preserve
   all notRun records; skipped and omitted phases leave the corresponding M1a
   questions unresolved. Never silently shorten a case or call omitted/skipped
   measurements measured.
6. On a failure or interrupt, let the lane reap its own children and clean up.
   After it exits, use only its printed guarded cleanup and verify commands.
   Verify affected offline cases while still offline, then manually restore
   networking and run the overall online verification. Preserved or changed
   entries require review, not broad route/resolver/interface deletion.
7. Record the exit status, final restoration report, per-case records and any
   quality invalidations. Exit 69 means foreign resolver drift and incomplete
   full restoration, not success. Only after verification run the printer's
   exact three-file removal and empty-directory removal line. Retain private
   manifests unless the successful session prints their optional exact cleanup.

No root run or production split-routing/scoped-DNS implementation is established
by the desktop build, signature, role-refusal or fixture-test results.
