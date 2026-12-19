import Darwin
import Foundation
import PrivilegedIPC
@testable import SessionBrokerRuntime
import Testing

/// Recorded-shape tool output with documentation addresses only.
enum RecordedOutput {
    static let routes = """
    Routing tables

    Internet:
    Destination        Gateway            Flags               Netif Expire
    default            192.0.2.1          UGScg                 en0
    192.0.2            link#4             UCS                   en0      !
    192.0.2.1/32       link#4             UCS                   en0      !
    192.0.2.1          2:0:0:0:0:1        UHLWIir               en0   1180
    192.0.2.77         2:0:0:0:0:2        UHLWI                 en0    912
    198.51.100.0/24    203.0.113.1        UGSc                utun4
    203.0.113.1        203.0.113.2        UH                  utun4
    224.0.0/4          link#4             UmCS                  en0      !

    Internet6:
    Destination                             Gateway                                 Flags               Netif Expire
    default                                 2001:db8::1                             UGcIg               utun0
    2001:db8::/64                           link#4                                  UC                    en0
    2001:db8::5                             2:0:0:0:0:3                             UHLWI                 en0
    2001:db8:1::/64                         2001:db8::1                             UcI                 utun0

    """

    static let resolvers = """
    DNS configuration

    resolver #1
      search domain[0] : example.com
      nameserver[0] : 192.0.2.53
      if_index : 14 (en0)
      flags    : Request A records
      reach    : 0x00020002 (Reachable,Directly Reachable Address)

    resolver #2
      domain   : local
      options  : mdns
      timeout  : 5
      flags    : Request A records
      reach    : 0x00000000 (Not Reachable)
      order    : 300000

    DNS configuration (for scoped queries)

    resolver #1
      search domain[0] : example.com
      nameserver[0] : 192.0.2.53
      if_index : 14 (en0)
      flags    : Scoped, Request A records
      reach    : 0x00020002 (Reachable,Directly Reachable Address)
    """
}

@Suite(.timeLimit(.minutes(1))) struct SnapshotParserTests {
    @Test func helperLabelMatchesTheApp() {
        #expect(SessionHelper.label == PeerCodeSigningRequirements.helperIdentifier)
    }

    @Test func routesKeepStableRowsAndDropClonedAndLinkLayerRows() throws {
        let rows = try SnapshotParsers.routes(RecordedOutput.routes)
        let text = Set(rows.map(\.description))
        #expect(text == [
            "inet default 192.0.2.1 UGScg en0",
            "inet 192.0.2 link#4 UCS en0",
            "inet 192.0.2.1/32 link#4 UCS en0",
            "inet 198.51.100.0/24 203.0.113.1 UGSc utun4",
            "inet 203.0.113.1 203.0.113.2 UH utun4",
            "inet 224.0.0/4 link#4 UmCS en0",
            "inet6 default 2001:db8::1 UGcIg utun0",
            "inet6 2001:db8::/64 link#4 UC en0",
            "inet6 2001:db8:1::/64 2001:db8::1 UcI utun0",
        ])
    }

    @Test func malformedRouteTablesFail() {
        for bad in [
            "",
            "Routing tables\n",
            "Internet:\nDest Gateway Flags Netif\n",
            "Internet:\nDestination Gateway Flags Netif Expire\ndefault 192.0.2.1\n",
            "Internet:\nDestination Gateway Flags Netif Expire\na b C d e f\n",
            "Internet:\nDestination Gateway Flags Netif Expire\na b U-! en0\n",
            "default 192.0.2.1 UGSc en0\n",
            "Internet:\n",
        ] {
            #expect(throws: SnapshotFailure.self, "\(bad)") { _ = try SnapshotParsers.routes(bad) }
        }
    }

    @Test func incompleteRouteTablesFail() {
        let full = RecordedOutput.routes
        let truncatedMidRow = String(full.dropLast(12))
        // Cut inside the last field: the row still looks complete ("utu"),
        // so only the missing final newline shows the truncation.
        let truncatedMidField = String(full.dropLast(3))
        let noInet6 = String(full[..<full.range(of: "Internet6:")!.lowerBound])
        let inet6HeaderOnly = String(full[..<full.range(of: "default                                 2001:db8::1")!.lowerBound])
        let noInetHeader = full.replacingOccurrences(of: "Internet:\n", with: "")
        let swapped = String(full[full.range(of: "Internet6:")!.lowerBound...]) + noInet6
        for bad in [truncatedMidRow, truncatedMidField, noInet6, inet6HeaderOnly, noInetHeader, swapped, full + "Internet:\n"] {
            #expect(throws: SnapshotFailure.self, "\(bad)") { _ = try SnapshotParsers.routes(bad) }
        }
        #expect(throws: Never.self) { _ = try SnapshotParsers.routes(full) }
    }

    @Test func staticRoutesAreKeptEvenWithLinkLayerOrClonedFlags() throws {
        let text = RecordedOutput.routes.replacingOccurrences(
            of: "192.0.2.77         2:0:0:0:0:2        UHLWI                 en0    912\n",
            with: "192.0.2.77         2:0:0:0:0:2        UHLWI                 en0    912\n192.0.2.99         2:0:0:0:0:9        UHLS                  en0\n192.0.2.98         2:0:0:0:0:8        UHLWS                 en0\n")
        let rows = try SnapshotParsers.routes(text).map(\.description)
        #expect(rows.contains("inet 192.0.2.99 2:0:0:0:0:9 UHLS en0"))
        #expect(rows.contains("inet 192.0.2.98 2:0:0:0:0:8 UHLWS en0"))
        #expect(!rows.contains { $0.contains("192.0.2.77") })
    }

    @Test func aDuplicateRouteIsADifference() throws {
        let line = "198.51.100.0/24    203.0.113.1        UGSc                utun4\n"
        let baseline = try SnapshotParsers.routes(RecordedOutput.routes)
        let doubled = try SnapshotParsers.routes(RecordedOutput.routes.replacingOccurrences(of: line, with: line + line))
        #expect(doubled.count == baseline.count + 1)
        let before = HostSnapshot(routes: baseline, tunnels: [], resolvers: [], helper: .absent)
        let after = HostSnapshot(routes: doubled, tunnels: [], resolvers: [], helper: .absent)
        #expect(before.differences(to: after) == [
            .routeAdded(RouteRow(family: "inet", destination: "198.51.100.0/24", gateway: "203.0.113.1", flags: "UGSc", interface: "utun4")),
        ])
        #expect(after.differences(to: before).count == 1)
        // Row order alone is not a difference.
        let reordered = HostSnapshot(routes: baseline.reversed(), tunnels: [], resolvers: [], helper: .absent)
        #expect(before.differences(to: reordered).isEmpty)
    }

    @Test func aNameserverOrderSwapIsADifference() throws {
        let two = RecordedOutput.resolvers.replacingOccurrences(
            of: "resolver #1\n  search domain[0] : example.com\n  nameserver[0] : 192.0.2.53\n  if_index : 14 (en0)\n  flags    : Request A records",
            with: "resolver #1\n  search domain[0] : example.com\n  nameserver[0] : 192.0.2.53\n  nameserver[1] : 198.51.100.53\n  if_index : 14 (en0)\n  flags    : Request A records")
        let swapped = two.replacingOccurrences(of: "nameserver[0] : 192.0.2.53\n  nameserver[1] : 198.51.100.53",
                                               with: "nameserver[0] : 198.51.100.53\n  nameserver[1] : 192.0.2.53")
        #expect(swapped != two)
        let before = HostSnapshot(routes: [], tunnels: [], resolvers: try SnapshotParsers.resolvers(two), helper: .absent)
        let after = HostSnapshot(routes: [], tunnels: [], resolvers: try SnapshotParsers.resolvers(swapped), helper: .absent)
        #expect(before.differences(to: after).count == 2)
        // So is a search order swap.
        let searches = RecordedOutput.resolvers.replacingOccurrences(of: "  search domain[0] : example.com\n  nameserver[0] : 192.0.2.53\n  if_index : 14 (en0)\n  flags    : Request A records",
                                                                     with: "  search domain[0] : example.com\n  search domain[1] : example.net\n  nameserver[0] : 192.0.2.53\n  if_index : 14 (en0)\n  flags    : Request A records")
        let searchesSwapped = searches.replacingOccurrences(of: "search domain[0] : example.com\n  search domain[1] : example.net",
                                                            with: "search domain[0] : example.net\n  search domain[1] : example.com")
        #expect(try SnapshotParsers.resolvers(searches) != SnapshotParsers.resolvers(searchesSwapped))
        // A duplicated block is a difference too.
        let block = "\nresolver #2\n  domain   : local\n  options  : mdns\n  timeout  : 5\n  flags    : Request A records\n  reach    : 0x00000000 (Not Reachable)\n  order    : 300000\n"
        let duplicated = RecordedOutput.resolvers.replacingOccurrences(of: block, with: block + block.replacingOccurrences(of: "#2", with: "#3"))
        #expect(try SnapshotParsers.resolvers(duplicated).count == SnapshotParsers.resolvers(RecordedOutput.resolvers).count + 1)
    }

    @Test func resolversDropReachAndFlagsAndRenumbering() throws {
        let blocks = try SnapshotParsers.resolvers(RecordedOutput.resolvers)
        #expect(blocks.count == 3)
        #expect(blocks.contains("DNS configuration | search domain[0]: example.com | nameserver[0]: 192.0.2.53 | if_index: (en0)"))
        #expect(blocks.contains("DNS configuration (for scoped queries) | search domain[0]: example.com | nameserver[0]: 192.0.2.53 | if_index: (en0)"))
        // Changes in reachability, request flags, numbering or interface
        // index alone are not differences.
        let shifted = RecordedOutput.resolvers
            .replacingOccurrences(of: "0x00020002 (Reachable,Directly Reachable Address)", with: "0x00000000 (Not Reachable)")
            .replacingOccurrences(of: "Request A records", with: "Request A records, Request AAAA records")
            .replacingOccurrences(of: "resolver #2", with: "resolver #7")
            .replacingOccurrences(of: "if_index : 14 (en0)", with: "if_index : 15 (en0)")
        #expect(try SnapshotParsers.resolvers(shifted) == blocks)
        // A new nameserver or domain is.
        let added = RecordedOutput.resolvers.replacingOccurrences(of: "nameserver[0] : 192.0.2.53\n  if_index : 14 (en0)\n  flags    : Request A records",
                                                                  with: "nameserver[0] : 192.0.2.53\n  nameserver[1] : 198.51.100.53\n  if_index : 14 (en0)\n  flags    : Request A records")
        #expect(added != RecordedOutput.resolvers)
        #expect(try SnapshotParsers.resolvers(added) != blocks)
    }

    @Test func malformedResolverOutputFails() {
        for bad in ["", "resolver #1\n  nameserver[0] : 192.0.2.53\n", "DNS configuration\nresolver #x\n",
                    "DNS configuration\n  nameserver[0] : 192.0.2.53\n", "DNS configuration\nresolver #1\n  no colon here\n"] {
            #expect(throws: SnapshotFailure.self, "\(bad)") { _ = try SnapshotParsers.resolvers(bad) }
        }
    }

    @Test func helperStatus() throws {
        #expect(try SnapshotParsers.helper(.exited(0)) == .registered)
        #expect(try SnapshotParsers.helper(.exited(113)) == .absent)
        for status: LaneTermination in [.exited(1), .exited(5), .signaled(SIGKILL)] {
            #expect(throws: SnapshotFailure.self) { _ = try SnapshotParsers.helper(status) }
        }
    }

    @Test func differencesAgainstABaseline() {
        let route = RouteRow(family: "inet", destination: "198.51.100.0/24", gateway: "203.0.113.1", flags: "UGSc", interface: "utun4")
        let other = RouteRow(family: "inet", destination: "default", gateway: "192.0.2.1", flags: "UGScg", interface: "en0")
        let baseline = HostSnapshot(routes: [other], tunnels: ["utun0"], resolvers: ["a"], helper: .absent)
        #expect(baseline.differences(to: baseline) == [])
        let after = HostSnapshot(routes: [route], tunnels: ["utun0", "utun4"], resolvers: ["b"], helper: .registered)
        #expect(baseline.differences(to: after) == [
            .routeAdded(route), .routeRemoved(other), .tunnelAdded("utun4"),
            .resolverAdded("b"), .resolverRemoved("a"), .helper(from: .absent, to: .registered),
        ])
    }
}

@Suite(.timeLimit(.minutes(2))) struct SystemSnapshotterTests {
    /// Stub tools printing recorded output; the launchctl stub's exit status
    /// is configurable.
    private func snapshotter(_ stubs: StubDirectory, helperStatus: Int = 113, routes: String = RecordedOutput.routes,
                             routesStatus: Int = 0, resolverDirectory: String? = nil) throws -> SystemSnapshotter {
        try Data(routes.utf8).write(to: stubs.root.appendingPathComponent("routes.txt"))
        try Data(RecordedOutput.resolvers.utf8).write(to: stubs.root.appendingPathComponent("resolvers.txt"))
        var snapshotter = SystemSnapshotter(helperLabel: SessionHelper.label)
        snapshotter.netstat = try stubs.script("netstat", "[ \"$1\" = -rn ] || exit 9\n/bin/cat '\(stubs.root.path)/routes.txt'\nexit \(routesStatus)")
        snapshotter.scutil = try stubs.script("scutil", "[ \"$1\" = --dns ] || exit 9\n/bin/cat '\(stubs.root.path)/resolvers.txt'")
        snapshotter.launchctl = try stubs.script("launchctl",
            "[ \"$1\" = print ] && [ \"$2\" = system/\(SessionHelper.label) ] || exit 9\nexit \(helperStatus)")
        snapshotter.resolverDirectory = resolverDirectory ?? stubs.root.appendingPathComponent("no-resolver-dir").path
        snapshotter.interfaces = { ["utun0", "utun4"] }
        return snapshotter
    }

    @Test func capturesFromTheTools() async throws {
        let stubs = try StubDirectory()
        let resolverDir = stubs.root.appendingPathComponent("resolver")
        try FileManager.default.createDirectory(at: resolverDir, withIntermediateDirectories: false)
        try Data("nameserver 192.0.2.53\n".utf8).write(to: resolverDir.appendingPathComponent("example.com"))
        let tool = try snapshotter(stubs, resolverDirectory: resolverDir.path)
        let snapshot = try await offPool { Result { try tool.capture() } }.get()
        #expect(snapshot.routes.count == 9)
        #expect(snapshot.tunnels == ["utun0", "utun4"])
        #expect(snapshot.helper == .absent)
        #expect(snapshot.resolvers.count == 4)
        #expect(snapshot.resolvers.contains { $0.hasPrefix("resolver-file example.com ") })

        // A changed resolver file is a difference.
        try Data("nameserver 198.51.100.53\n".utf8).write(to: resolverDir.appendingPathComponent("example.com"))
        let changed = try await offPool { Result { try tool.capture() } }.get()
        #expect(snapshot.differences(to: changed).count == 2)
    }

    @Test func unreadableStateFailsInsteadOfMatching() async throws {
        let stubs = try StubDirectory()
        let registered = try snapshotter(stubs, helperStatus: 0)
        #expect(try await offPool { Result { try registered.capture() } }.get().helper == .registered)
        for status in [1, 5] {
            let tool = try snapshotter(stubs, helperStatus: status)
            await #expect(throws: SnapshotFailure.self) { try await offPool { Result { try tool.capture() } }.get() }
        }
        // Valid-looking output from a tool that failed is not trusted.
        let failedTool = try snapshotter(stubs, routesStatus: 1)
        await #expect(throws: SnapshotFailure.self) { try await offPool { Result { try failedTool.capture() } }.get() }
        let badRoutes = try snapshotter(stubs, routes: "garbage\n")
        await #expect(throws: SnapshotFailure.self) { try await offPool { Result { try badRoutes.capture() } }.get() }
        // A resolver directory that is not a directory, or holds a FIFO, fails.
        let fifoDir = stubs.root.appendingPathComponent("fifo-dir")
        try FileManager.default.createDirectory(at: fifoDir, withIntermediateDirectories: false)
        #expect(mkfifo(fifoDir.appendingPathComponent("x").path, 0o600) == 0)
        let fifo = try snapshotter(stubs, resolverDirectory: fifoDir.path)
        await #expect(throws: SnapshotFailure.self) { try await offPool { Result { try fifo.capture() } }.get() }
        let notDir = try snapshotter(stubs, resolverDirectory: stubs.root.appendingPathComponent("routes.txt").path)
        await #expect(throws: SnapshotFailure.self) { try await offPool { Result { try notDir.capture() } }.get() }
    }

    @Test func realInterfaceIndexIsReadable() async throws {
        let names = try await offPool { Result { try SystemSnapshotter.tunnelInterfaces() } }.get()
        #expect(names.allSatisfy { $0.hasPrefix("utun") })
    }
}

@Suite(.timeLimit(.minutes(2))) struct ToolCommandTests {
    @Test func emptyEnvironmentNullStdinAndCapturedOutput() async throws {
        let env = try await offPool { Result { try ToolCommand.run("/usr/bin/env", []) } }.get()
        #expect(env == ToolOutput(status: .exited(0), stdout: []))
        let stubs = try StubDirectory()
        let script = try stubs.script("tool", "/usr/bin/wc -c | /usr/bin/tr -d ' '\necho err >&2\nexit 3")
        let output = try await offPool { Result { try ToolCommand.run(script, []) } }.get()
        #expect(output.status == .exited(3))
        #expect(String(decoding: output.stdout, as: UTF8.self) == "0\n")
    }

    @Test func aHungToolTimesOutAndIsKilled() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("tool", "trap '' INT TERM\nwhile :; do /bin/sleep 0.05; done")
        // Timed on the running thread: the wait to resume the test task on a
        // busy pool is not part of the bound.
        let (result, elapsed) = await offPool { () -> (Result<ToolOutput, Error>, Duration) in
            let start = ContinuousClock.now
            let result = Result { try ToolCommand.run(script, [], timeout: .milliseconds(500)) }
            return (result, ContinuousClock.now - start)
        }
        #expect(throws: ToolFailure.timedOut(script)) { try result.get() }
        #expect(elapsed < .seconds(10), "\(elapsed)")
    }

    @Test func endOfOutputIsNotProofOfExit() async throws {
        let stubs = try StubDirectory()
        // Closes its output at once, then keeps running and ignores SIGTERM.
        let script = try stubs.script("tool", "exec >&-\ntrap '' INT TERM\nwhile :; do /bin/sleep 0.05; done")
        // Timed on the running thread: the wait to resume the test task on a
        // busy pool is not part of the bound.
        let (result, elapsed) = await offPool { () -> (Result<ToolOutput, Error>, Duration) in
            let start = ContinuousClock.now
            let result = Result { try ToolCommand.run(script, [], timeout: .milliseconds(500)) }
            return (result, ContinuousClock.now - start)
        }
        #expect(throws: ToolFailure.timedOut(script)) { try result.get() }
        #expect(elapsed < .seconds(10), "\(elapsed)")
    }

    @Test func aStrayLeftInTheGroupIsKilledAndReported() async throws {
        let stubs = try StubDirectory()
        let marker = stubs.root.appendingPathComponent("stray.pid").path
        let script = try stubs.script("tool", "/bin/sleep 1000 >/dev/null &\necho $! > '\(marker)'\necho hi")
        await #expect(throws: ToolFailure.strays(script, 1)) {
            try await offPool { Result { try ToolCommand.run(script, []) } }.get()
        }
        let stray = try #require(pid_t(String(contentsOfFile: marker, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)))
        #expect(LaneRun.processState(stray) != .running)
    }

    /// Records group signals and the child's pid, so the test can reap a
    /// child the command was made to leave alone.
    final class Recorder: @unchecked Sendable {
        let lock = NSLock()
        var signals: [Int32] = []
        var pid: pid_t = 0
    }

    private func recordingSystem(_ recorder: Recorder) -> ToolSystem {
        var system = ToolSystem.real
        let real = ToolSystem.real
        system.signalGroup = { pid, signal in recorder.lock.withLock { recorder.signals.append(signal) }; real.signalGroup(pid, signal) }
        system.observe = { pid in recorder.lock.withLock { recorder.pid = pid }; return real.observe(pid) }
        return system
    }

    private func reapLeftover(_ recorder: Recorder) async {
        let pid = recorder.lock.withLock { recorder.pid }
        guard pid > 0 else { return }
        _ = await offPool { var status: Int32 = 0; return waitpid(pid, &status, 0) }
    }

    @Test func aFailedExitObservationIsUnknownAndSendsNoSignal() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("tool", "echo hi")
        let recorder = Recorder()
        var system = recordingSystem(recorder)
        let observed = system.observe
        system.observe = { pid in _ = observed(pid); return .failed(EIO) }
        let fixedSystem = system
        let result = await offPool { Result { try ToolCommand.run(script, [], timeout: .seconds(5), maximumBytes: 1024, system: fixedSystem) } }
        #expect(throws: ToolFailure.unknown(script, "exit not observed (errno \(EIO))")) { try result.get() }
        #expect(recorder.lock.withLock { recorder.signals }.isEmpty)
        await reapLeftover(recorder)
    }

    @Test func anUnlistableGroupOrAFailedReapIsUnknown() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("tool", "echo hi")
        let recorder = Recorder()
        var noListing = recordingSystem(recorder)
        noListing.members = { _ in nil }
        let fixedNoListing = noListing
        let first = await offPool { Result { try ToolCommand.run(script, [], timeout: .seconds(5), maximumBytes: 1024, system: fixedNoListing) } }
        #expect(throws: ToolFailure.unknown(script, "group not listed")) { try first.get() }
        #expect(recorder.lock.withLock { recorder.signals }.isEmpty)
        await reapLeftover(recorder)

        let emptyRecorder = Recorder()
        var empty = recordingSystem(emptyRecorder)
        empty.members = { _ in [] }
        let fixedEmpty = empty
        let leaderless = await offPool { Result { try ToolCommand.run(script, [], timeout: .seconds(5), maximumBytes: 1024, system: fixedEmpty) } }
        #expect(throws: ToolFailure.unknown(script, "group not listed")) { try leaderless.get() }
        await reapLeftover(emptyRecorder)

        let second = Recorder()
        var noReap = recordingSystem(second)
        noReap.reap = { _ in nil }
        let fixedNoReap = noReap
        let result = await offPool { Result { try ToolCommand.run(script, [], timeout: .seconds(5), maximumBytes: 1024, system: fixedNoReap) } }
        #expect(throws: ToolFailure.unknown(script, "reap failed")) { try result.get() }
        await reapLeftover(second)
    }

    @Test func oversizeOutputFails() async throws {
        let stubs = try StubDirectory()
        let script = try stubs.script("tool", "while :; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done")
        await #expect(throws: ToolFailure.oversize(script)) {
            try await offPool { Result { try ToolCommand.run(script, [], maximumBytes: 64 * 1024) } }.get()
        }
    }
}
