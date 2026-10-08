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
malformed IP header or fragment addressed to the fixture makes the case
inconclusive, so a parser rejection cannot establish that no query arrived.

The supervisor persists an ownership manifest before granting a mutation and
before deleting an owned resource. Applied entries carry the created interface
identity or exact route/value identity. Pending additions and removals remain
ambiguous after a crash and are preserved if a matching resource exists.
Observation failure is never treated as absence. Cleanup removes resolver
entries before routes and fake interfaces, after the worker is reaped.

The root worker handshake, baseline capture, durable manifest, route/store/fake
interface adapters, UDP responder and in-memory capture are built but have
not been run as root. The supervisor owns and reaps the fixed system peer
tool before cleanup, so it cannot outlive a failed worker. Lookup clients are
built and guarded. Case dispatch and interactive measurement commands are pending subsequent
slices. These checks do not establish any macOS routing or resolver result.

Lookup evidence is paired per lookup window: the API outcome, fixture UDP
receipt count and matched physical UDP count travel together. An outcome alone
is not evidence of public-DNS use. Physical UDP counts distinguish questions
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
