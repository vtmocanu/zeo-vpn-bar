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

Each case also reports every tunnel-packet rejection reason. A bad checksum,
malformed IP header or fragment addressed to the fixture makes the case
inconclusive, so a parser rejection cannot establish that no query arrived.

The supervisor persists an ownership manifest before granting a mutation and
before deleting an owned resource. Applied entries carry the created interface
identity or exact route/value identity. Pending additions and removals remain
ambiguous after a crash and are preserved if a matching resource exists.
Observation failure is never treated as absence. Cleanup removes resolver
entries before routes and fake interfaces, after the worker is reaped.

The root worker handshake, baseline capture and durable manifest plumbing are
built but have not been run as root. Case dispatch, concrete route/store/fake
interface operations, in-memory capture and interactive measurement commands
are pending subsequent slices. These pure tests do not establish any macOS
routing or resolver measurement result.
