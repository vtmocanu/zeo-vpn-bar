import Darwin
import Foundation
import LiveFixtureGateway
import Network
import Security
import Testing
import VPNCore
@testable import LocalChecks

private let page: [UInt8] = tcpTestServerAddress
private let client: [UInt8] = tcpTestClientAddress
private let name = "page.example.com"

/// A listener on the loopback address that turns each connection into the
/// packets a tunnel would carry, and the answers into bytes again. So the
/// product's own request talks to the servers inside a tunnel without one.
private final class PacketBridge: @unchecked Sendable {
    let port: UInt16
    private let listener: Int32
    private let pages: LiveTunnelPages
    private let lock = NSLock()
    private var all: [LiveTunnelPages.Seen] = []
    private var isStopped = false
    private var faults: [String] = []

    var seen: [LiveTunnelPages.Seen] { lock.withLock { all } }
    /// What the bridge itself could not do. Empty in every good run.
    var problems: [String] { lock.withLock { faults } }

    struct Failure: Error {}

    init(_ server: LiveTunnelPages.Server) throws {
        pages = LiveTunnelPages(client: client, servers: [page: server])
        listener = socket(AF_INET, SOCK_STREAM, 0)
        // Here, because the accepted connection inherits it. Once the product
        // has hung up it can no longer be set, and the next write would end
        // the whole test process.
        var on: Int32 = 1
        let isSafe = setsockopt(listener, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0
        var address = sockaddr_in(), length = socklen_t(MemoryLayout<sockaddr_in>.size)
        (address.sin_len, address.sin_family, address.sin_addr.s_addr) = (UInt8(length), sa_family_t(AF_INET), INADDR_LOOPBACK.bigEndian)
        let descriptor = listener
        let isReady = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, length) == 0 && listen(descriptor, 1) == 0 && getsockname(descriptor, $0, &length) == 0
            }
        }
        guard isSafe, isReady else { close(listener); throw Failure() }
        port = UInt16(bigEndian: address.sin_port)
        Thread.detachNewThread { self.work() }
    }

    func stop() { lock.withLock { isStopped = true } }

    private var isOver: Bool { lock.withLock { isStopped } }
    private func fault(_ text: String) { lock.withLock { faults.append(text) } }

    private func wait(_ descriptor: Int32) -> Bool {
        while !isOver {
            var entry = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            if poll(&entry, 1, 20) > 0 { return true }
        }
        return false
    }

    private func work() {
        defer { close(listener) }
        guard wait(listener) else { return }
        let peer = accept(listener, nil, nil)
        guard peer >= 0 else { return fault("accept") }
        defer { close(peer) }
        var sequence: UInt32 = 77, acknowledged: UInt32 = 0
        /// Sends one packet and takes everything that follows from it.
        func give(_ flags: UInt8, _ payload: [UInt8] = []) {
            var flags = flags, payload = payload
            while true {
                let packet = TCPTestSegment(sequence: sequence, acknowledged: acknowledged, flags: flags, payload: payload).packet
                sequence = sequence &+ UInt32(payload.count) &+ (flags & (TCPTestFlag.syn | TCPTestFlag.fin) == 0 ? 0 : 1)
                guard let answer = pages.receive(packet) else { return fault("not for a page") }
                lock.withLock { all += answer.reports.map(\.seen) }
                var isNew = false
                for bytes in answer.packets {
                    guard let read = TCPTestAnswer(bytes) else { return fault("a bad packet") }
                    let isCounted = read.flags & (TCPTestFlag.syn | TCPTestFlag.fin) != 0
                    guard !read.payload.isEmpty || isCounted else { continue }
                    acknowledged = read.sequence &+ UInt32(read.payload.count) &+ (isCounted ? 1 : 0)
                    isNew = true
                    // The product may have closed by now, as it may in a tunnel.
                    if !read.payload.isEmpty { _ = send(peer, read.payload, read.payload.count, 0) }
                    if read.flags & TCPTestFlag.fin != 0 { shutdown(peer, SHUT_WR) }
                }
                guard isNew else { return }
                (flags, payload) = (TCPTestFlag.ack, [])
            }
        }
        give(TCPTestFlag.syn)
        var buffer = [UInt8](repeating: 0, count: 1_360)
        while wait(peer) {
            let count = recv(peer, &buffer, buffer.count, 0)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return give(count == 0 ? TCPTestFlag.ack | TCPTestFlag.fin : TCPTestFlag.rst) }
            give(TCPTestFlag.ack | TCPTestFlag.psh, Array(buffer.prefix(count)))
        }
    }
}

private func certificate(_ bytes: [UInt8]) throws -> SecCertificate { try #require(SecCertificateCreateWithData(nil, Data(bytes) as CFData)) }

/// Waits for what the bridge's thread does after the product is done.
private func eventually(_ holds: () -> Bool) async throws {
    for _ in 0..<500 where !holds() { try await Task.sleep(for: .milliseconds(10)) }
}

@Suite("Live fixture: pages inside the tunnel", .timeLimit(.minutes(1)))
struct TunnelPagesTests {
    /// The product's request for a page of `server`.
    private func ask(_ bridge: PacketBridge, root: [UInt8], as typed: String = name) async throws -> AttemptOutcome {
        let site = try WebsiteAddress("https://\(typed):\(bridge.port)/")
        let address = try #require(IPAddressLiteral(bytes: [127, 0, 0, 1]))
        return await WebsiteRequest.run(site, at: address, anchors: [try certificate(root)])
    }

    private func isBefore(_ first: LiveTunnelPages.Seen, _ second: LiveTunnelPages.Seen, in seen: [LiveTunnelPages.Seen]) -> Bool {
        guard let one = seen.firstIndex(of: first), let two = seen.firstIndex(of: second) else { return false }
        return one < two
    }

    @Test func theProductGetsItsPage() async throws {
        let served = try LivePage(name, from: LivePageIssuer())
        let bridge = try PacketBridge(.page(served))
        defer { bridge.stop() }
        #expect(try await ask(bridge, root: served.copy(.root)) == .observed(.answered(status: 200, redirect: nil)))
        let request = LiveTunnelPages.Seen.request(host: "\(name):\(bridge.port)")
        func hasEnded() -> Bool { bridge.seen.contains(.closed) || bridge.seen.contains(.reset) }
        try await eventually(hasEnded)
        let seen = bridge.seen
        #expect(bridge.problems.isEmpty && hasEnded())
        #expect(!seen.contains { switch $0 { case .failed, .refused: true; default: false } })
        #expect(isBefore(.opened, .began, in: seen) && isBefore(.began, .hello(name: name), in: seen))
        #expect(isBefore(.hello(name: name), .certificateArrived, in: seen) && isBefore(.certificateArrived, .certificateAccepted, in: seen))
        #expect(isBefore(.certificateAccepted, request, in: seen))
        #expect(seen.count { if case .request = $0 { true } else { false } } == 1)
        #expect(!seen.contains { if case .afterRequest = $0 { true } else { false } })
    }

    @Test func aPageThatTheProductDoesNotTrustGetsNoRequest() async throws {
        let served = try LivePage(name, from: LivePageIssuer()), other = try LivePage(name, from: LivePageIssuer())
        // Another root, another name, and a server that leaves its issuer out.
        let cases: [(LivePage, [UInt8], String)] = [
            (served, try other.copy(.root), name), (served, try served.copy(.root), "other.example.com"),
            (try LivePage(name, from: LivePageIssuer(), leavesIssuerOut: true), [], name),
        ]
        for (served, root, typed) in cases {
            let bridge = try PacketBridge(.page(served))
            defer { bridge.stop() }
            #expect(try await ask(bridge, root: root.isEmpty ? served.copy(.root) : root, as: typed) == .observed(.certificateNotTrusted))
            try await eventually { bridge.seen.contains(.clientFinished) || bridge.seen.contains(.reset) }
            #expect(bridge.seen.contains(.hello(name: typed)) && bridge.seen.contains(.certificateArrived) && bridge.problems.isEmpty)
            #expect(!bridge.seen.contains { if case .request = $0 { true } else { false } })
        }
    }

    @Test func aSilentServerTakesTheStartOfTLSAndSaysNothing() async throws {
        let served = try LivePage(name, from: LivePageIssuer()), root = try served.copy(.root)
        let bridge = try PacketBridge(.silent)
        defer { bridge.stop() }
        let asked = Task { try await ask(bridge, root: root) }
        try await eventually { bridge.seen.contains(.began) }
        #expect(bridge.seen.filter { $0 != .more } == [.opened, .began])
        asked.cancel()
        #expect(try await asked.value == .interrupted)
    }

    @Test func theAddressesAreInTheCertificateAndOnlyThoseThatWereGiven() throws {
        let addresses = LivePage.Addresses(issuer: "http://203.0.113.41/i", state: "http://203.0.113.42/s", list: "http://203.0.113.43/l")
        let all = try LivePage(name, from: LivePageIssuer(), addresses: addresses).copy(.server)
        let none = try LivePage(name, from: LivePageIssuer()).copy(.server)
        func holds(_ bytes: [UInt8], _ text: String) -> Bool { Data(bytes).range(of: Data(text.utf8)) != nil }
        for text in ["http://203.0.113.41/i", "http://203.0.113.42/s", "http://203.0.113.43/l"] {
            #expect(holds(all, text) && !holds(none, text))
        }
        #expect(holds(none, name))
    }

    private func pages(_ server: LiveTunnelPages.Server = .silent) -> LiveTunnelPages { LiveTunnelPages(client: client, servers: [page: server]) }
    private func first(port: UInt16, sequence: UInt32 = 5) -> [UInt8] {
        TCPTestSegment(sourcePort: port, sequence: sequence, flags: TCPTestFlag.syn).packet
    }

    @Test func packetsForNoServerAreLeftToOthers() {
        let pages = pages()
        #expect(pages.receive([]) == nil)
        #expect(pages.receive(TCPTestSegment(destination: [198, 51, 100, 34], sequence: 5, flags: TCPTestFlag.syn).packet) == nil)
        #expect(pages.receive(TCPTestSegment(sequence: 5, flags: TCPTestFlag.syn, transport: 17).packet) == nil)
        #expect(pages.receive(first(port: 50_000))?.packets.count == 1)
    }

    @Test func aNewConnectionIsTakenOnlyAfterTheLastOne() {
        let pages = pages()
        func failed(_ answer: LiveTunnelPages.Answer?) -> Bool { answer?.reports.map(\.seen) == [.failed(.secondConnection)] }
        #expect(pages.receive(first(port: 50_000))?.packets.count == 1)
        let reset = TCPTestSegment(sequence: 6, flags: TCPTestFlag.rst).packet
        #expect(pages.receive(reset)?.reports.map(\.seen) == [.reset])
        #expect(pages.receive(first(port: 50_001))?.packets.count == 1)
        #expect(failed(pages.receive(first(port: 50_002))))
        // Said once, and it stays so.
        #expect(pages.receive(first(port: 50_003)) == LiveTunnelPages.Answer())
    }

    @Test func aPacketOfAnOlderConnectionIsAFailure() {
        let pages = pages()
        let old = TCPTestSegment(sequence: 6, acknowledged: 7, flags: TCPTestFlag.ack, payload: [1]).packet
        #expect(pages.receive(old)?.reports.map(\.seen) == [.failed(.sequence)])
    }

    @Test func everyReportSaysHowMuchWasTaken() throws {
        let pages = pages()
        let opening = try #require(pages.receive(first(port: 50_000))?.packets.first.flatMap(TCPTestAnswer.init))
        func give(_ sequence: UInt32, _ count: Int) -> [LiveTunnelPages.Report]? {
            pages.receive(TCPTestSegment(sequence: sequence, acknowledged: opening.sequence &+ 1, flags: TCPTestFlag.ack,
                                         payload: [UInt8](repeating: 1, count: count)).packet)?.reports
        }
        #expect(give(6, 0)?.map(\.taken) == [0])
        #expect(give(6, 5)?.map(\.seen) == [.began])
        let more = give(11, 7)
        #expect(more?.map(\.seen) == [.more] && more?.map(\.taken) == [12])
        // A repeat is not taken again.
        #expect(give(11, 7)?.map(\.taken) == [12])
    }

    /// The loop over packets that are made one by one from what was sent before,
    /// and everything it did, in order.
    private enum Step: Equatable { case sent(flags: UInt8), seen(LiveTunnelPages.Seen) }

    private func run(_ packets: [(_ last: TCPTestAnswer?) -> [UInt8]], failing: Int? = nil, as failure: FixtureTunnelDNS.Sent = .failed,
                     isReported: Bool = true) -> (end: FixtureTunnelDNS.End, steps: [Step]) {
        var packets = packets, bytes: [UInt8] = [], steps: [Step] = [], sends = 0, last: TCPTestAnswer?
        let limits = FixtureTunnelDNS.Limits(idleMilliseconds: 1_000, frameMilliseconds: 1_000, maximumFrameBytes: 1_400)
        let end = FixtureTunnelDNS.run(slot: .slotA, limits: limits, now: { 0 }, receive: { count, _ in
            if bytes.isEmpty {
                guard !packets.isEmpty else { return .stopped }
                let packet = packets.removeFirst()(last)
                bytes = LiveCSTPHeader.encode(.data, length: packet.count) + packet
            }
            defer { bytes.removeFirst(min(count, bytes.count)) }
            return .bytes(Array(bytes.prefix(count)))
        }, send: { frame in
            sends += 1
            if sends == failing { return failure }
            // One whole frame, with one good packet.
            guard LiveCSTPHeader.parse(Array(frame.prefix(8)), maximumLength: 1_400) == LiveCSTPHeader(kind: .data, length: frame.count - 8),
                  let answer = TCPTestAnswer(Array(frame.dropFirst(8))) else { return .failed }
            last = answer
            steps.append(.sent(flags: answer.flags))
            return .sent
        }, event: { _ in true }, pages: pages(), seen: { steps.append(.seen($0.seen)); return isReported })
        return (end, steps)
    }

    @Test func theLoopReportsOnlyAfterItSent() {
        let (syn, ack) = (TCPTestFlag.syn, TCPTestFlag.ack)
        let packets: [(TCPTestAnswer?) -> [UInt8]] = [
            { _ in first(port: 50_000) },
            // The third packet brings bytes: one answer and two reports in one step.
            { TCPTestSegment(sequence: 6, acknowledged: ($0?.sequence ?? 0) &+ 1, flags: ack, payload: [1]).packet },
        ]
        let good = run(packets)
        #expect(good.end == .stopped && good.steps == [.sent(flags: syn | ack), .sent(flags: ack), .seen(.opened), .seen(.began)])
        // The answer of that step does not go out, so nothing is said about it.
        let failed = run(packets, failing: 2), stopped = run(packets, failing: 2, as: .stopped)
        #expect(failed.end == .sendFailed && failed.steps == [.sent(flags: syn | ack)])
        #expect(stopped.end == .stopped && stopped.steps == [.sent(flags: syn | ack)])
        // A report that nobody takes ends it.
        let untold = run(packets, isReported: false)
        #expect(untold.end == .receiptFailed && untold.steps == [.sent(flags: syn | ack), .sent(flags: ack), .seen(.opened)])
    }

    @Test func aSecondRequestIsCounted() async throws {
        let served = try LivePage(name, from: LivePageIssuer())
        let bridge = try PacketBridge(.page(served))
        defer { bridge.stop() }
        let options = NWProtocolTLS.Options(), queue = DispatchQueue(label: "zeo.test.two-requests")
        sec_protocol_options_set_verify_block(options.securityProtocolOptions, { _, _, complete in complete(true) }, queue)
        let port = try #require(NWEndpoint.Port(rawValue: bridge.port))
        let connection = NWConnection(host: .ipv4(.loopback), port: port, using: NWParameters(tls: options))
        defer { connection.forceCancel() }
        let request = "GET / HTTP/1.1\r\nHost: page.example.com\r\n\r\n"
        connection.start(queue: queue)
        connection.send(content: Data((request + request).utf8), completion: .contentProcessed { _ in })
        try await eventually { bridge.seen.contains(.afterRequest(bytes: request.utf8.count)) }
        #expect(bridge.seen.contains(.request(host: name)) && bridge.seen.contains(.afterRequest(bytes: request.utf8.count)))
    }

    /// The same certificate twice: once the client confirms it, once it resets.
    @Test func aResetIsNoArrival() throws {
        let served = try LivePage(name, from: LivePageIssuer())
        // A whole start of TLS, made by the system's own TLS.
        let hello = try startOfTLS()
        func start() throws -> (pages: LiveTunnelPages, sequence: UInt32, sent: UInt32) {
            let pages = pages(.page(served))
            let opening = try #require(pages.receive(first(port: 50_000))?.packets.first.flatMap(TCPTestAnswer.init))
            var sequence: UInt32 = 6, sent = opening.sequence &+ 1, seen: [LiveTunnelPages.Seen] = []
            for start in stride(from: 0, to: hello.count, by: 1_360) {
                let part = Array(hello[start..<min(start + 1_360, hello.count)])
                let packet = TCPTestSegment(sequence: sequence, acknowledged: opening.sequence &+ 1, flags: TCPTestFlag.ack, payload: part).packet
                let answer = try #require(pages.receive(packet))
                seen += answer.reports.map(\.seen)
                for packet in answer.packets { sent = sent &+ UInt32(try #require(TCPTestAnswer(packet)).payload.count) }
                sequence += UInt32(part.count)
            }
            #expect(seen.filter { $0 != .more } == [.opened, .began, .hello(name: name)])
            return (pages, sequence, sent)
        }
        let confirmed = try start()
        func confirm(_ number: UInt32) -> [LiveTunnelPages.Seen]? {
            confirmed.pages.receive(TCPTestSegment(sequence: confirmed.sequence, acknowledged: number, flags: TCPTestFlag.ack).packet)?.reports.map(\.seen)
        }
        // All but the last byte is not enough.
        #expect(confirm(confirmed.sent &- 1) == [])
        #expect(confirm(confirmed.sent) == [.certificateArrived])
        let reset = try start()
        #expect(reset.pages.receive(TCPTestSegment(sequence: reset.sequence, flags: TCPTestFlag.rst).packet)?.reports.map(\.seen) == [.reset])
    }

    /// What the system sends first when it asks for the page.
    private func startOfTLS() throws -> [UInt8] {
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(listener) }
        var address = sockaddr_in(), length = socklen_t(MemoryLayout<sockaddr_in>.size)
        (address.sin_len, address.sin_family, address.sin_addr.s_addr) = (UInt8(length), sa_family_t(AF_INET), INADDR_LOOPBACK.bigEndian)
        let isReady = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listener, $0, length) == 0 && listen(listener, 1) == 0 && getsockname(listener, $0, &length) == 0
            }
        }
        try #require(isReady)
        let options = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(options.securityProtocolOptions, name)
        let port = try #require(NWEndpoint.Port(rawValue: UInt16(bigEndian: address.sin_port)))
        let connection = NWConnection(host: .ipv4(.loopback), port: port, using: NWParameters(tls: options))
        connection.start(queue: DispatchQueue(label: "zeo.test.start-of-tls"))
        defer { connection.forceCancel() }
        var ready = pollfd(fd: listener, events: Int16(POLLIN), revents: 0)
        try #require(poll(&ready, 1, 10_000) == 1)
        let peer = accept(listener, nil, nil)
        try #require(peer >= 0)
        defer { close(peer) }
        var limit = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        var all: [UInt8] = []
        // One record: five bytes that name its length, and the rest.
        while all.count < 5 || all.count < 5 + (Int(all[3]) << 8 | Int(all[4])) {
            var buffer = [UInt8](repeating: 0, count: 4_096)
            let count = recv(peer, &buffer, buffer.count, 0)
            try #require(count > 0)
            all += buffer.prefix(count)
        }
        return all
    }
}
