import Darwin
import dnssd
import Foundation
import Testing
import VPNCore
@testable import LocalChecks

/// The real sockets, on the loopback address only.
@Suite("Check transport", .timeLimit(.minutes(1)))
struct SystemCheckTransportTests {
    typealias B = DNSBytes

    static func query(_ responder: LocalResponder) async throws -> CheckObservation {
        await SystemCheckTransport(resolverPort: responder.port).query(try DNSMessageTests.query(), resolver: try address(loopback))
    }

    static func good(_ id: UInt16) -> [UInt8] {
        B.header(id: id, answers: 1) + B.question() + B.record(data: [198, 51, 100, 7])
    }

    static func found() throws -> CheckObservation { .addresses([try address("198.51.100.7")]) }

    // MARK: Connections

    @Test("a listener is connected to, and receives nothing")
    func connects() async throws {
        let listener = try LocalSocket(type: SOCK_STREAM)
        #expect(listen(listener.descriptor, 1) == 0)
        #expect(await SystemCheckTransport().connect(to: try address(loopback), port: listener.port) == .connected)
        let peer = accept(listener.descriptor, nil, nil)
        #expect(peer >= 0)
        defer { close(peer) }
        // The end of the stream at once: no byte came first.
        var byte: UInt8 = 0
        #expect(recv(peer, &byte, 1, 0) == 0)
    }

    @Test("a closed port refuses")
    func refuses() async throws {
        let closed = try ClosedPort(type: SOCK_STREAM)
        #expect(await SystemCheckTransport().connect(to: try address(loopback), port: closed.port) == .refused)
        withExtendedLifetime(closed) {}
    }

    @Test("a cancelled connection and query return at once")
    func cancelled() async throws {
        let silent = try LocalSocket(type: SOCK_DGRAM)
        let transport = SystemCheckTransport(resolverPort: silent.port)
        let question = try DNSMessageTests.query()
        let resolver = try address(loopback)
        let connection = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return await transport.connect(to: resolver, port: silent.port)
        }
        #expect(await connection.value != .connected)
        let query = Task { await transport.query(question, resolver: resolver) }
        // The query has arrived, so its socket is open and waiting.
        var ready = pollfd(fd: silent.descriptor, events: Int16(POLLIN), revents: 0)
        while poll(&ready, 1, 0) == 0 { await Task.yield() }
        query.cancel()
        #expect(await query.value == .timedOut)
    }

    // MARK: Queries

    @Test("the resolver gets exactly the question, and its answer is read")
    func answers() async throws {
        let responder = try LocalResponder { [Self.good($0)] }
        #expect(try await Self.query(responder) == Self.found())
        let received = await responder.received
        #expect(Array(received.dropFirst(2)) == Array(try DNSMessageTests.query().encoded(id: 0).dropFirst(2)))
    }

    @Test("what does not match is passed over until the answer comes")
    func strayFirst() async throws {
        let responder = try LocalResponder { id in [[], [1, 2, 3], Self.good(id ^ 1), Self.good(id)] }
        #expect(try await Self.query(responder) == Self.found())
    }

    @Test("a matching answer that is broken, too large, cut or an error ends the run as that", arguments: [
        // One record announced and none sent; then 600 bytes too many.
        (0x8180, 1, 0, CheckObservation.malformedAnswer), (0x8180, 0, 600, .malformedAnswer),
        (0x8380, 1, 0, .truncatedAnswer), (0x8183, 0, 0, .nameNotFound), (0x8182, 0, 0, .serverFailure),
    ])
    func broken(flags: Int, answers: Int, padding: Int, expected: CheckObservation) async throws {
        let responder = try LocalResponder { id in
            [B.header(id: id, flags: flags, answers: answers) + B.question() + [UInt8](repeating: 0, count: padding), Self.good(id)]
        }
        #expect(try await Self.query(responder) == expected)
    }

    @Test("an answer without an address says so")
    func empty() async throws {
        let responder = try LocalResponder { [B.header(id: $0, answers: 0) + B.question()] }
        #expect(try await Self.query(responder) == .noAddress)
    }

    @Test("a flood of wrong answers ends the query, and never passes")
    func flood() async throws {
        let responder = try LocalResponder { id in [[UInt8]](repeating: Self.good(id ^ 1), count: 200) }
        #expect(try await Self.query(responder) == .noMatchingReply)
    }

    @Test("a cancelled query says whether anything had come")
    func strayOnly() async throws {
        let responder = try LocalResponder { id in [Self.good(id ^ 1)] }
        let query = Task { try await Self.query(responder) }
        _ = await responder.received
        // The stray answer has been sent; give the socket its turn to read it.
        try await Task.sleep(for: .milliseconds(200))
        query.cancel()
        #expect([.noMatchingReply, .timedOut].contains(try await query.value))
    }

    @Test("a closed port on this Mac refuses the query")
    func queryRefused() async throws {
        let closed = try ClosedPort(type: SOCK_DGRAM)
        let observation = await SystemCheckTransport(resolverPort: closed.port).query(try DNSMessageTests.query(), resolver: try address(loopback))
        #expect(observation == .queryRefused)
        withExtendedLifetime(closed) {}
    }

    // MARK: The system's resolver

    @Test("this Mac's own name for itself is found, and nothing changes after the end")
    func localhost() async throws {
        let lookup = SystemCheckTransport().lookUp("localhost")
        var progress = await lookup.progress(beyond: 0)
        while progress.state == .open { progress = await lookup.progress(beyond: progress.addresses.count) }
        let last = await lookup.finish()
        #expect(last.addresses.contains(try address(loopback)))
        #expect(await lookup.finish() == last)
        #expect(await lookup.progress(beyond: 0) == last)
    }

    @Test("a lookup can be ended before it began, and by cancelling")
    func endedLookup() async throws {
        let unused = SystemCheckTransport().lookUp("localhost")
        #expect(await unused.finish() == LookupProgress())
        #expect(await unused.progress(beyond: 0) == LookupProgress())
        let lookup = SystemCheckTransport().lookUp("localhost")
        // Never more than this many, so only the cancellation ends the wait.
        let waiting = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return await lookup.progress(beyond: 1000)
        }
        // Cancelled before it could wait, so nothing was started.
        #expect(await waiting.value == LookupProgress())
        #expect(await lookup.finish() == LookupProgress())
    }

    @Test("an address family has reported only when its last callback says so")
    func familyState() {
        let more = DNSServiceFlags(kDNSServiceFlagsMoreComing)
        let (success, noRecord, noName) = (Int(kDNSServiceErr_NoError), Int(kDNSServiceErr_NoSuchRecord), Int(kDNSServiceErr_NoSuchName))
        var state = LookupFamilyState()
        // An alias alone is no outcome.
        state.receive(code: success, flags: 0, hasAddress: false)
        #expect(!state.hasReported)
        state.receive(code: success, flags: more, hasAddress: true)
        #expect(!state.hasReported)
        // The last callback of a batch need not bring an address.
        state.receive(code: success, flags: 0, hasAddress: false)
        #expect(state.hasReported && !state.hasFailed)

        for code in [noRecord, noName] {
            var negative = LookupFamilyState()
            // Flags mean nothing with an error.
            negative.receive(code: code, flags: more, hasAddress: false)
            #expect(negative.hasReported && !negative.hasFailed)
            #expect(negative.nameNotFound == (code == noName))
        }
        var failed = LookupFamilyState()
        failed.receive(code: Int(kDNSServiceErr_Unknown), flags: 0, hasAddress: false)
        #expect(failed.hasFailed && !failed.hasReported)
    }

    // MARK: Limits of the module

    @Test("the module can reach no helper, credential, process or shell")
    func noPrivilege() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let folder = root.appendingPathComponent("Sources/LocalChecks", isDirectory: true)
        let files = try FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil).filter { $0.pathExtension == "swift" }
        #expect(files.count >= 6)
        let allowed: Set<String> = [
            "import VPNCore", "import Darwin", "import Dispatch", "import dnssd",
            "import struct Foundation.Date", "import struct Foundation.UUID",
        ]
        let more: [String: Set<String>] = [
            // The request for a page needs TLS and the system's trust settings.
            "WebsiteRequest.swift": ["import Network", "import Security", "import struct Foundation.Data"],
            // The relay waits on a thread of its own, and hands a test's own
            // certificates on to the request.
            "PageRelay.swift": ["import class Foundation.NSLock", "import class Foundation.Thread", "import Security"],
            // A connected socket is given from one thread to another.
            "SystemCheckTransport.swift": ["import class Foundation.NSLock"],
        ]
        for file in files {
            let text = try String(contentsOf: file, encoding: .utf8)
            let allowed = allowed.union(more[file.lastPathComponent] ?? [])
            for line in text.split(separator: "\n") where line.contains("import ") && !line.hasPrefix("//") {
                #expect(allowed.contains(String(line)), "\(file.lastPathComponent): \(line)")
            }
            for token in ["Process(", "posix_spawn", "fork(", "exec", "system(", "popen(", "getaddrinfo", "gethostby", "dlopen", "NSXPC", "SecItem", "SecKey", "SecIdentity", "SecPKCS12"] {
                #expect(!text.contains(token), "\(file.lastPathComponent): \(token)")
            }
        }
        let manifest = try String(contentsOf: root.appendingPathComponent("Package.swift"), encoding: .utf8)
        #expect(manifest.contains(#".target(name: "LocalChecks", dependencies: ["VPNCore"])"#))
    }
}
