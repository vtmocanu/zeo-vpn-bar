# Network measurement spike

The PRD #4 spike measures macOS resolver selection and route lifetime before
the split-routing contracts are frozen. Its code lives in the privileged test
lane and is never shipped in the app or helper.

The pure fixture tests run without root:

```sh
task privileged:network-spike:self-test
```

`task test` already runs these suites as part of the complete unit tests.
`task gate` includes `task test`, so it also covers them without a second run.

The fixture accepts DNS questions for a generated nonce under `.test` domains
on documentation server addresses. It answers UDP with positive A, AAAA or
SOA records, authoritative NXDOMAIN with a negative-cache SOA, SERVFAIL, silence,
or truncation. For TCP fallback it records a SYN arriving on the owned tunnel
and sends no response. It implements no TCP connection or reassembly.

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

Each case also reports every tunnel-packet rejection reason. A bad checksum,
malformed IP header, fragment, DNS question or transport rejection addressed to the fixture makes the case
inconclusive, so a parser rejection cannot establish that no query arrived.

The supervisor persists an ownership manifest before granting a mutation and
before deleting an owned resource. Applied entries carry the created interface
identity or exact route/value identity. Pending additions and removals remain
ambiguous after a crash and are preserved if a matching resource exists.
Observation failure is never treated as absence. Cleanup removes resolver
entries before routes and fake interfaces, after the worker is reaped.

The worker handshake, baseline capture, durable manifest, route/store/fake
interface adapters, UDP responder, capture, lookup clients, case dispatch and
interactive commands are implemented. They have not been run as root. The
supervisor owns and reaps the fixed system peer tool before cleanup. Helper
kill extends the existing parent-owned driver fixture, with attested interface
address configuration and a separate durable route ledger. These desktop
checks do not establish any macOS routing or resolver result.

Lookup evidence is paired per lookup window: the API outcome, fixture UDP
receipt count and matched physical UDP count travel together. An outcome alone
is not evidence of public-DNS use. Physical UDP counts compare wire label arrays and distinguish questions
under the case's actual match domains, the explicit unmatched control, and
other traffic. Only matched questions support a leak observation. Interleaved
control traffic cannot contribute to that count. A physical port-53 SYN remains
ambiguous and makes the case inconclusive.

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
task app:build
task privileged:network-spike:build
task privileged:network-spike:command
```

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

The online matrix runs measurements 1-7 first, after a keypress confirming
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

The original online baseline must return before default-DNS testing. For each
candidate (`emptyMatchDefault`, `unmatchedDefault`) the prompt says:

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


The routed serverUnreachable leg is retained: one reader on the owned tunnel
dispatches packets to the positive first fixture or a silent second endpoint.
Queries to the published second server count as receipts without a response.
This separately measures switching to an unanswered endpoint on the same tunnel;
serverSilent changes the first endpoint's response mode instead. The subsequent
withoutServerRoute leg still withdraws the second endpoint's owned host routes.

Foreign-only classification rejects changed manifest entries, any remaining
spike server address in the resolver dump (including the default candidates
without a nonce domain), and any owned tunnel name. Resolver baseline changes
are session-level events, not emptyMatchDefault observations. The final check
uses this classification regardless of whether offline ran: foreign-only drift
reports resolverBaselineChanged and exits 69; owned or protected-state differences
are hard failures. Read-command children have their own process groups so a
terminal interrupt reaches the lane without terminating cleanup's scutil/netstat.
Dscacheutil names cannot begin with an option-like hyphen.
