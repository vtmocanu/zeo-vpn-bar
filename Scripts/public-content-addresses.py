#!/usr/bin/env python3
"""Filter NUL-framed git-grep index matches, never whole files or ranges."""
import re
import sys

# Exact canonical literals used as public mathematical constants/negative
# fixtures. No deployment endpoints, blanket subnet rules or inline bypasses.
ALLOWED = {
    "Sources/VPNCore/NetworkPolicy.swift": frozenset({
        "169.254.0.0/16", "fe80::/10",
    }),
    "Tests/VPNCoreTests/NetworkPolicyTests.swift": frozenset({
        "169.254.7.0/24", "fe80::/64",
    }),
    # The refusals of an own hostname need one of each (user, 2027-01-01).
    "Tests/VPNCoreTests/HostEntryTests.swift": frozenset({
        "127.0.0.1", "169.254.1.1",
    }),
    "Tests/ZeoVPNHelperCoreTests/LeftOutRoutesTests.swift": frozenset({
        "127.0.0.0/8",
    }),
    "Tests/ZeoVPNBarUITests/LeftOutRoutesTests.swift": frozenset({
        "fe80::/64",
    }),
    "Sources/ZeoVPNHelper/Networking/RoutePreprocessing.swift": frozenset({
        "127.0.0.0/8", "169.254.0.0/16", "fe80::/10",
    }),
    # The app's copy of the helper's ranges above; a test holds them equal.
    "Sources/VPNRuntime/RouteOverlap.swift": frozenset({
        "127.0.0.0/8", "169.254.0.0/16", "fe80::/10",
    }),
    "Tests/ZeoVPNHelperCoreTests/DNSCandidateSelectionTests.swift": frozenset({
        "169.254.1.53", "169.254.255.53", "fe80::53", "febf::53",
        "127.0.0.53", "169.254.0.0/16",
    }),
    "Tests/ZeoVPNHelperCoreTests/RouteSliceDNSPlanTests.swift": frozenset({
        "169.254.1.53", "127.0.0.53", "fe80::1",
    }),
    "Tests/ZeoVPNHelperCoreTests/RouteSlicePlanTests.swift": frozenset({
        "fe80::1", "127.0.0.0/8",
    }),
    "Tests/ZeoVPNHelperCoreTests/RouteSliceCrossLeasePlanTests.swift": frozenset({
        "fe80::1",
    }),
    "Tests/ZeoVPNHelperCoreTests/RouteReleasePlanTests.swift": frozenset({
        "fe80::2",
    }),
    "Tests/ZeoVPNHelperCoreTests/Support/CrossLeaseFixture.swift": frozenset({
        "fe80::1",
    }),
    "Tests/ZeoVPNHelperCoreTests/RouteSliceJournalTests.swift": frozenset({
        "fe80::1", "fe80::ffff:ffff:ffff:ffff",
    }),
    "Tests/ZeoVPNHelperCoreTests/RouteTableTests.swift": frozenset({
        "127.0.0.1/32", "fe80::1",
    }),
    "Tests/ZeoVPNHelperCoreTests/SystemNetworkSnapshotTests.swift": frozenset({
        "127.0.0.1", "127.0.0.0", "169.254.3.4", "fe80::1", "fe80::1%en0",
        "fe80::1%", "fe80::1%en-0", "fe80::1%en0%x",
    }),
    "Tests/ZeoVPNHelperCoreTests/NetworkServiceAddressesTests.swift": frozenset({
        "127.0.0.1", "fe80::1", "fe80::1%en0",
    }),
    "Tests/ZeoVPNBarUITests/DNSInventoryTests.swift": frozenset({
        "127.0.0.1", "fe80::1%en0",
    }),
    "Tests/ZeoVPNBarUITests/OtherDNSDisplayTests.swift": frozenset({
        "127.0.0.1",
    }),
    "Tests/IntegrationTests/NetworkSpikeReadinessRoutesTests.swift": frozenset({
        "fe80::1%en0", "fe80::1", "fe80::1%nowhere",
    }),
    "Tests/ZeoVPNHelperCoreTests/RoutePreprocessingTests.swift": frozenset({
        "127.0.0.0/8", "127.0.0.1/32", "169.254.0.0/16", "169.254.1.0/24",
        "fe80::/10", "fe80::/16", "febf::/16", "169.254.0.0/15",
    }),
}
SELF_PATH = "Scripts/public-content-addresses.py"


def approved(path, source, pattern):
    allowed = ALLOWED.get(path, frozenset())
    if path == SELF_PATH:
        # This file declares the public tokens. Only their exact union is
        # excepted here, never arbitrary addresses or entire source lines.
        allowed = frozenset().union(*ALLOWED.values())
    if not allowed or pattern.search(source) is None:
        return False
    masked = source
    for literal in sorted(allowed, key=len, reverse=True):
        masked = masked.replace('"' + literal + '"', '"PUBLIC_RESERVED_LITERAL"')
    return masked != source and pattern.search(masked) is None


def records(data):
    # --null -n -a emits path NUL line NUL content LF. Paths can contain
    # colons/newlines, so a human-oriented path:line parser is not safe.
    position = 0
    while position < len(data):
        try:
            path_end = data.index(b"\0", position)
            line_end = data.index(b"\0", path_end + 1)
        except ValueError:
            raise ValueError("Malformed index-match framing") from None
        path = data[position:path_end]
        line = data[path_end + 1:line_end]
        if not path or not line.isdigit() or int(line) < 1:
            raise ValueError("Malformed index-match header")
        content_end = data.find(b"\n", line_end + 1)
        if content_end < 0:
            content_end = len(data)
        yield path.decode("utf-8", errors="replace"), data[line_end + 1:content_end].decode("utf-8", errors="replace")
        position = content_end + 1


def main():
    if len(sys.argv) != 2:
        print("Address filtering needs one scan pattern.", file=sys.stderr)
        return 2
    try:
        pattern = re.compile(sys.argv[1], re.IGNORECASE)
    except re.error:
        print("Address scan pattern could not be compiled.", file=sys.stderr)
        return 2
    data = sys.stdin.buffer.read()
    if not data:
        return 3  # Expected only when git grep also reports no matches (exit 1).
    findings = 0
    try:
        for number, (path, source) in enumerate(records(data), 1):
            if not approved(path, source, pattern):
                findings += 1
                # No raw matched data, private path or terminal escape reaches CI.
                print(f"Unapproved private-looking address in index match {number}.")
    except ValueError:
        print("Address matcher returned malformed records.", file=sys.stderr)
        return 2
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
