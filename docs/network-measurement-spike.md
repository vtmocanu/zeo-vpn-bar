# Network measurement spike

The PRD #4 spike measures macOS resolver selection and route lifetime before
the split-routing contracts are frozen. Its code lives in the privileged test
lane and is never shipped in the app or helper.

The pure fixture tests run without root:

```sh
task privileged:network-spike:self-test
```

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

The root orchestration, in-memory capture, guarded cleanup and interactive
measurement commands are pending subsequent spike slices. These pure tests
do not establish any macOS routing or resolver measurement result.
