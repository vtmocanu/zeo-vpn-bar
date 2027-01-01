import COpenVPN
import Darwin
import Foundation
import Testing
import VPNCore
@testable import OpenVPNRunnerCore

/// One connection on a thread of its own, with a socket pair as its tunnel.
final class Client: @unchecked Sendable {
    let connection: OpenVPNConnection
    /// The test's end of the tunnel. Packets have the four-byte utun header.
    let tunnel: Int32
    private let otherEnd: Int32
    private let condition = NSCondition()
    private var events: [OpenVPNConnectionEvent] = []
    private var end: OpenVPNConnectionEnd?

    init(_ keys: TestKeys, _ server: TestServer, tcp: Bool = false, host: String? = nil, usesServerRoutes: Bool = true, stopFirst: Bool = false,
         change: (inout OpenVPNStart) throws -> Void = { _ in },
         during: @escaping @Sendable (OpenVPNConnectionEvent) -> Void = { _ in }) throws {
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_DGRAM, 0, &ends) == 0)
        tunnel = ends[0]
        otherEnd = ends[1]
        let gateway = try #require(IPAddressLiteral(rawValue: TestServer.address))
        var start = try Self.settings(gateway, keys, server, tcp: tcp)
        try change(&start)
        let box = Box()
        connection = try #require(OpenVPNConnection(
            gateway: gateway, host: host, allowsCBC: start.allowsCBC, allowsCompression: start.compression?.needsConsent == true,
            usesServerRoutes: usesServerRoutes, tunnel: otherEnd, onEvent: { event in
                box.client?.add(event)
                during(event)
            }))
        box.client = self
        if stopFirst { connection.stop() }
        let request = Request(start)
        let thread = Thread { [connection, self] in
            let result = connection.run(request.take())
            condition.lock()
            end = result
            condition.broadcast()
            condition.unlock()
        }
        thread.stackSize = 8 << 20
        thread.start()
    }

    private static func settings(
        _ gateway: IPAddressLiteral, _ keys: TestKeys, _ server: TestServer, tcp: Bool
    ) throws -> OpenVPNStart {
        var start = OpenVPNStart(
            address: gateway, port: server.port, transport: tcp ? .tcp : .udp,
            trust: .authority(try keys.text("ca.crt"), mark: .extendedKeyUsage, name: nil))
        start.clientCertificate = try keys.text("client.crt")
        start.clientKey = SecretBytes(copying: try keys.bytes("client.key"))
        start.connectTimeoutSeconds = 6
        start.cipher = .aes256GCM
        return start
    }

    func request(_ keys: TestKeys, _ server: TestServer) throws -> OpenVPNStart {
        try Self.settings(try #require(IPAddressLiteral(rawValue: TestServer.address)), keys, server, tcp: false)
    }

    private final class Box: @unchecked Sendable { weak var client: Client? }

    private final class Request: @unchecked Sendable {
        private var start: OpenVPNStart?
        init(_ start: consuming OpenVPNStart) { self.start = consume start }
        func take() -> OpenVPNStart { start.take()! }
    }

    private func add(_ event: OpenVPNConnectionEvent) {
        condition.lock()
        events.append(event)
        condition.broadcast()
        condition.unlock()
    }

    private func wait<Value>(_ value: () -> Value?) -> Value? {
        condition.lock()
        defer { condition.unlock() }
        let deadline = Date(timeIntervalSinceNow: 40)
        while true {
            if let found = value() { return found }
            guard condition.wait(until: deadline) else { return value() }
        }
    }

    func waitForEnd() -> OpenVPNConnectionEnd? { wait { end } }

    /// The report, once connected. Nil when the connection ended before.
    func waitForConnection() -> (OpenVPNNetworkReport, OpenVPNProtection)? {
        let connected: Bool? = wait { events.contains(.connected) ? true : end != nil ? false : nil }
        guard connected == true else { return nil }
        return condition.withLock {
            for case .network(let report, let protection) in events { return (report, protection) }
            return nil
        }
    }

    func waitForSecondConnection() -> Bool {
        wait { events.count { $0 == .connected } > 1 ? true : end != nil ? false : nil } ?? false
    }

    func waitForReconnecting() -> Bool {
        wait { events.contains(.reconnecting) ? true : end != nil ? false : nil } ?? false
    }

    /// What reconnects agreed on, where it was something else than before.
    var newProtections: [OpenVPNProtection] {
        condition.withLock { events.compactMap { if case .protection(let value) = $0 { value } else { nil } } }
    }

    var newOffers: [EngineNetworkMetadata] {
        condition.withLock { events.compactMap { if case .offer(let report) = $0 { report.metadata } else { nil } } }
    }

    var networkReports: Int {
        condition.withLock { events.count { if case .network = $0 { true } else { false } } }
    }

    var isStillInItsFirstConnection: Bool {
        condition.withLock { end == nil && !events.contains(.reconnecting) && events.count { $0 == .connected } == 1 }
    }

    func finish() {
        connection.stop()
        _ = waitForEnd()
        close(tunnel)
        close(otherEnd)
    }

    func send(_ packet: [UInt8]) { _ = Darwin.send(tunnel, packet, packet.count, 0) }

    /// Asks an address that nobody has.
    func use(seconds: Double, until isDone: () -> Bool = { false }) throws {
        let own = try #require(waitForConnection()?.0.metadata.ipv4?.address.rawValue)
        let question = packet(from: own, to: "198.51.100.200", payload: [1])
        let deadline = Date(timeIntervalSinceNow: seconds)
        while Date() < deadline, !isDone() {
            send(question)
            usleep(300_000)
        }
    }

    var hasEnded: Bool { condition.withLock { end != nil } }

    var connections: Int { condition.withLock { events.count { $0 == .connected } } }

    func receive() -> [UInt8]? {
        var limit = timeval(tv_sec: 0, tv_usec: 300_000)
        setsockopt(tunnel, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size))
        var buffer = [UInt8](repeating: 0, count: 2_048)
        let count = recv(tunnel, &buffer, buffer.count, 0)
        return count > 0 ? Array(buffer.prefix(count)) : nil
    }
}

/// A UDP packet with the header that macOS puts before each packet of a utun.
private func packet(from source: String, to destination: String, payload: [UInt8]) -> [UInt8] {
    let length = 28 + payload.count
    var ip: [UInt8] = [0x45, 0, UInt8(length >> 8), UInt8(length & 0xFF), 0, 0, 0, 0, 64, 17, 0, 0]
    ip += source.split(separator: ".").map { UInt8($0)! } + destination.split(separator: ".").map { UInt8($0)! }
    var sum = stride(from: 0, to: 20, by: 2).reduce(UInt32(0)) { $0 + UInt32(ip[$1]) << 8 + UInt32(ip[$1 + 1]) }
    while sum > 0xFFFF { sum = sum & 0xFFFF + sum >> 16 }
    ip[10] = UInt8(~sum >> 8 & 0xFF)
    ip[11] = UInt8(~sum & 0xFF)
    let udp: [UInt8] = [0x30, 0x39, 0x30, 0x39, UInt8((length - 20) >> 8), UInt8((length - 20) & 0xFF), 0, 0]
    return [0, 0, 0, UInt8(AF_INET)] + ip + udp + payload
}

@Suite(.serialized, .enabled(if: TestServer.program != nil, "needs TestServer/build.sh"), .timeLimit(.minutes(2)))
final class ConnectionTests {
    private static let sharedKeys = Result { try TestKeys() }
    private let keys: TestKeys

    init() throws { keys = try Self.sharedKeys.get() }

    /// Sends from one client to the other and back. The server passes packets
    /// on without an interface of its own.
    private func exchange(_ first: Client, _ second: Client, size: Int = 600) throws {
        let one = try #require(first.waitForConnection()?.0.metadata.ipv4?.address.rawValue)
        let two = try #require(second.waitForConnection()?.0.metadata.ipv4?.address.rawValue)
        let payload = [UInt8](repeating: 0x5A, count: size)
        for (sender, receiver, outgoing) in [
            (first, second, packet(from: one, to: two, payload: payload)),
            (second, first, packet(from: two, to: one, payload: payload)),
        ] {
            // The first packets can come before the server knows the new client.
            var arrived = false
            for _ in 0..<20 where !arrived {
                sender.send(outgoing)
                arrived = receiver.receive() == outgoing
            }
            #expect(arrived)
        }
    }

    @Test(arguments: [false, true])
    func connectsAndCarriesPackets(tcp: Bool) throws {
        let server = try TestServer(keys, tcp: tcp, options: [
            "push \"route 203.0.113.0 255.255.255.0\"", "push \"route 203.0.113.128 255.255.255.128 net_gateway\"",
            "push \"dhcp-option DNS 198.51.100.53\"", "push \"dhcp-option DOMAIN corp.example.com\"",
            "push \"redirect-gateway def1\"", "push \"tun-mtu 1400\"", "push \"dhcp-option WINS 198.51.100.54\"",
        ])
        defer { server.stop() }
        let first = try Client(keys, server, tcp: tcp)
        defer { first.finish() }
        let second = try Client(keys, server, tcp: tcp)
        defer { second.finish() }
        let (report, protection) = try #require(first.waitForConnection())
        #expect(report.metadata.ipv4SplitInclude.map(\.rawValue) == ["203.0.113.0/24", "198.51.100.0/24"])
        #expect(report.metadata.ipv4SplitExclude.map(\.rawValue) == ["203.0.113.128/25"])
        #expect(report.metadata.dnsServers.map(\.rawValue) == ["198.51.100.53"])
        #expect(report.metadata.splitDNSDomains.map(\.rawValue) == ["corp.example.com"])
        #expect(report.metadata.mtu == 1_400)
        #expect(report.metadata.gatewayAddress.rawValue == TestServer.address)
        #expect(report.hasWideRoute && report.metadata.allTrafficIPv4 == .explicit)
        #expect(report.otherOmissions == 1)
        #expect(!report.wantsBlocking)
        #expect(protection == OpenVPNProtection(cipher: .aes256GCM, digest: nil, unpacksCompression: false))
        try exchange(first, second)
        first.connection.stop()
        #expect(first.waitForEnd() == .stopped)
    }

    /// What the report says today about a server that wants all traffic: one
    /// wish for both families, also for a part of the addresses.
    @Test(arguments: [
        ([], false, .none, .none),
        (["redirect-gateway def1"], true, .explicit, .none),
        (["redirect-gateway def1 ipv6", "ifconfig-ipv6 2001:db8:ffff::2/64 2001:db8:ffff::1"], true, .explicit, .explicit),
        (["redirect-gateway ipv6 !ipv4", "ifconfig-ipv6 2001:db8:ffff::2/64 2001:db8:ffff::1"], true, .none, .explicit),
        // The tunnel has no IPv6 address, so nothing is left of it.
        (["redirect-gateway ipv6 !ipv4"], false, .none, .none),
        (["redirect-private def1"], false, .none, .none),
        (["redirect-private def1", "redirect-gateway def1"], false, .none, .none),
        (["route 0.0.0.0 0.0.0.0"], true, .explicit, .none),
        (["route 0.0.0.0 128.0.0.0", "route 128.0.0.0 128.0.0.0"], true, .explicit, .none),
        // Half of the addresses, which is no offer of everything.
        (["route 0.0.0.0 128.0.0.0"], true, .none, .none),
    ] as [([String], Bool, AllTrafficOffer, AllTrafficOffer)])
    func aServerSaysWhetherItCarriesAllTraffic(pushed: [String], hasWideRoute: Bool, ipv4: AllTrafficOffer, ipv6: AllTrafficOffer) throws {
        let server = try TestServer(keys, options: pushed.map { "push \"\($0)\"" })
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        let report = try #require(client.waitForConnection()?.0)
        #expect(report.hasWideRoute == hasWideRoute)
        #expect(report.metadata.allTrafficIPv4 == ipv4 && report.metadata.allTrafficIPv6 == ipv6)
        #expect(report.metadata.ipv4?.address.family == .ipv4)
        #expect(report.metadata.ipv6?.address.rawValue == (pushed.contains { $0.hasPrefix("ifconfig-ipv6") } ? "2001:db8:ffff::2" : nil))
        #expect(report.metadata.ipv4SplitInclude.map(\.rawValue) == ["198.51.100.0/24"])
        #expect(report.unreadableRoutes == 0)
    }

    @Test(arguments: ["tls-auth", "tls-crypt"])
    func aControlKeyWorksAndAWrongOneGetsNoAnswer(kind: String) throws {
        let server = try TestServer(keys, options: [kind == "tls-auth" ? "tls-auth control.key 0" : "tls-crypt control.key"])
        defer { server.stop() }
        let controlKind: OpenVPN.ControlKeyKind = kind == "tls-auth" ? .tlsAuth(direction: 1) : .tlsCrypt
        for (file, works) in [("control.key", true), ("other-control.key", false)] {
            let key = try keys.bytes(file)
            let client = try Client(keys, server) {
                $0.controlKeyKind = controlKind
                $0.controlKey = SecretBytes(copying: key)
            }
            defer { client.finish() }
            if works { #expect(client.waitForConnection() != nil) } else { #expect(client.waitForEnd() == .noAnswer) }
        }
    }

    // MARK: The old server

    private static let oldServer = [
        "ncp-disable", "cipher AES-128-CBC", "auth SHA1", "comp-lzo yes", "allow-compression yes", "tls-cipher DEFAULT",
    ]

    private func asOldClient(_ start: inout OpenVPNStart) throws {
        start.trust = .authority(try keys.text("ca.crt"), mark: .netscape, name: nil)
        start.cipher = .aes128CBC
        start.allowsCBC = true
        start.compression = .lzo
    }

    @Test func theOldServerWorksWithTheOldOptions() throws {
        let server = try TestServer(keys, certificate: "old-server", options: Self.oldServer)
        defer { server.stop() }
        let first = try Client(keys, server, change: asOldClient)
        defer { first.finish() }
        let second = try Client(keys, server, change: asOldClient)
        defer { second.finish() }
        let protection = try #require(first.waitForConnection()?.1)
        #expect(protection == OpenVPNProtection(cipher: .aes128CBC, digest: .sha1, unpacksCompression: true))
        // One repeated byte, so the server really compresses it on the way back.
        try exchange(first, second, size: 1_200)
    }

    /// The server negotiates nothing and names no cipher, and neither does the
    /// file. It must not look connected.
    @Test func aServerThatNamesNoCipherIsNotConnectedWithAGuess() throws {
        let old = try TestServer(keys, options: Self.oldServer)
        defer { old.stop() }
        let refused = try Client(keys, old) { $0.cipher = nil }
        defer { refused.finish() }
        #expect(refused.waitForEnd() == .noCommonCipher)
        #expect(refused.networkReports == 0)

        // One that negotiates names its cipher, and the file need not.
        let current = try TestServer(keys)
        defer { current.stop() }
        let client = try Client(keys, current) { $0.cipher = nil }
        defer { client.finish() }
        let (_, protection) = try #require(client.waitForConnection())
        #expect(!protection.cipher.isCBC)
    }

    /// Here the file names a cipher, and it is the wrong one.
    @Test func theOldServerIsRefusedWithoutTheUsersYes() throws {
        let server = try TestServer(keys, options: Self.oldServer)
        defer { server.stop() }
        // With the yes the same server carries packets.
        func withTheYes(_ start: inout OpenVPNStart) {
            start.cipher = .aes128CBC
            start.allowsCBC = true
            start.compression = .lzo
        }
        let old = try Client(keys, server, change: withTheYes)
        defer { old.finish() }
        let other = try Client(keys, server, change: withTheYes)
        defer { other.finish() }
        try exchange(old, other)

        let client = try Client(keys, server)
        defer { client.finish() }
        guard let (report, protection) = client.waitForConnection() else {
            let end = client.waitForEnd()
            #expect(end == .noCommonCipher || end == .compression)
            return
        }
        // Nothing tells this client the server's cipher, so it may believe that
        // it is connected. No packet gets through to it or from it.
        #expect(!protection.cipher.isCBC)
        let its = try #require(report.metadata.ipv4?.address.rawValue)
        let olds = try #require(old.waitForConnection()?.0.metadata.ipv4?.address.rawValue)
        let payload = [UInt8](repeating: 0x3C, count: 600)
        let toIt = packet(from: olds, to: its, payload: payload), fromIt = packet(from: its, to: olds, payload: payload)
        for _ in 0..<5 {
            old.send(toIt)
            #expect(client.receive() != toIt)
            client.send(fromIt)
            #expect(old.receive() != fromIt)
        }
        // The old connection still works, so the server was there all the time.
        try exchange(old, other)
    }

    @Test(arguments: [
        ("cipher AES-128-CBC", OpenVPNConnectionEnd.noCommonCipher), ("cipher BF-CBC", .noCommonCipher),
        ("cipher none", .noCommonCipher), ("auth MD5", .noCommonCipher), ("auth none", .noCommonCipher),
        ("compress lz4", .compression), ("compress lz4-v2", .compression), ("comp-lzo yes", .compression),
    ])
    func aPushOutsideTheLimitsEndsTheAttempt(option: String, end: OpenVPNConnectionEnd) throws {
        let server = try TestServer(keys, options: ["ncp-disable", "cipher AES-256-GCM", "push \"\(option)\""])
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        #expect(client.waitForEnd() == end)
        #expect(client.networkReports == 0)
    }

    @Test func bfCBCIsRefusedAlsoForAnOldProfile() throws {
        let server = try TestServer(keys, options: ["ncp-disable", "cipher AES-128-CBC", "push \"cipher BF-CBC\""])
        defer { server.stop() }
        let client = try Client(keys, server) {
            $0.cipher = .aes128CBC
            $0.allowsCBC = true
        }
        defer { client.finish() }
        #expect(client.waitForEnd() == .noCommonCipher)
    }

    // MARK: Certificates

    @Test(arguments: ["client", "unmarked"])
    func aCertificateThatIsNoServersIsRefused(certificate: String) throws {
        let server = try TestServer(keys, certificate: certificate)
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        #expect(client.waitForEnd() == .serverCertificate)
    }

    /// A fingerprint stands for a server certificate that no authority signed.
    /// The library must check the mark also where a fingerprint replaces the
    /// authority: only the certificate differs between the two servers.
    @Test(arguments: [("alone-server", true), ("alone-unmarked", false)])
    func theMarkCountsBesideAFingerprint(certificate: String, connects: Bool) throws {
        let server = try TestServer(keys, certificate: certificate)
        defer { server.stop() }
        let fingerprint = try keys.fingerprint("\(certificate).crt")
        let marked = try Client(keys, server) { $0.trust = .fingerprints([fingerprint], mark: .extendedKeyUsage) }
        defer { marked.finish() }
        if connects { #expect(marked.waitForConnection() != nil) } else { #expect(marked.waitForEnd() == .serverCertificate) }
        // The fingerprint itself is right: without the mark both connect.
        let plain = try Client(keys, server) { $0.trust = .fingerprints([fingerprint], mark: nil) }
        defer { plain.finish() }
        #expect(plain.waitForConnection() != nil)
    }

    @Test func anotherAuthorityIsRefused() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let other = try keys.text("other-ca.crt")
        let client = try Client(keys, server) { $0.trust = .authority(other, mark: .extendedKeyUsage, name: nil) }
        defer { client.finish() }
        #expect(client.waitForEnd() == .serverCertificate)
    }

    @Test(arguments: [("server.example", true), ("other.example", false)])
    func theServersNameIsChecked(name: String, works: Bool) throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let authority = try keys.text("ca.crt")
        let client = try Client(keys, server) { $0.trust = .authority(authority, mark: .extendedKeyUsage, name: .name(name)) }
        defer { client.finish() }
        if works { #expect(client.waitForConnection() != nil) } else { #expect(client.waitForEnd() == .serverCertificate) }
    }

    /// OpenSSL's level 2: an RSA key of 1024 bits is too short, and SHA-1 is no
    /// signature any more.
    @Test(arguments: ["short-server", "sha1-server"])
    func aWeakServerCertificateIsRefused(certificate: String) throws {
        let server = try TestServer(keys, certificate: certificate, options: ["tls-cipher DEFAULT:@SECLEVEL=0"])
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        #expect(client.waitForEnd() == .serverCertificate)
    }

    @Test func aWeakOwnCertificateIsNamed() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let (certificate, key) = (try keys.text("short-client.crt"), try keys.bytes("short-client.key"))
        let client = try Client(keys, server) {
            $0.clientCertificate = certificate
            $0.clientKey = SecretBytes(copying: key)
        }
        defer { client.finish() }
        #expect(client.waitForEnd() == .clientCertificate)
    }

    @Test func aForeignClientCertificateIsRefusedByTheServer() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let (certificate, key) = (try keys.text("foreign-client.crt"), try keys.bytes("foreign-client.key"))
        let client = try Client(keys, server) {
            $0.clientCertificate = certificate
            $0.clientKey = SecretBytes(copying: key)
        }
        defer { client.finish() }
        // This server drops the client and does not say why.
        #expect(client.waitForEnd() == .handshake)
    }

    // MARK: Ends

    @Test func aStoppedServerIsNoAnswerOrUnreachable() throws {
        let server = try TestServer(keys)
        server.stop()
        let client = try Client(keys, server)
        defer { client.finish() }
        let end = client.waitForEnd()
        #expect(end == .noAnswer || end == .unreachable)
    }

    @Test func aStopRightAfterTheStartIsNotLost() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        // Also while the tunnel is made, which takes about 30 ms here.
        for delay in [UInt32(0), 1_000, 100_000] + stride(from: 10_000, to: 60_000, by: 2_000) {
            let client = try Client(keys, server)
            usleep(delay)
            client.connection.stop()
            #expect(client.waitForEnd() == .stopped)
            client.finish()
        }
    }

    @Test func aStopBeforeTheStartOpensNoConnection() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let client = try Client(keys, server, stopFirst: true)
        defer { client.finish() }
        #expect(client.waitForEnd() == .stopped)
        #expect(!server.logText.contains("TLS: Initial packet"))
    }

    /// The first tick comes after 200 ms, and the tunnel is ready before it.
    @Test func aTunnelAfterTheTimeLimitIsNotUsed() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let client = try Client(keys, server) { $0.connectTimeoutSeconds = 0 }
        defer { client.finish() }
        let end = client.waitForEnd()
        #expect(end == .handshake || end == .noAnswer)
        #expect(client.networkReports == 0)
    }

    /// A server that is silent does not use up the time for the next one.
    @Test func aSilentServerEndsTheRunLongBeforeTheTimeLimit() throws {
        let server = try TestServer(keys)
        server.stop()
        // The port stays open and says nothing. A closed one would refuse at
        // once, and no time limit would be needed.
        let silent = socket(AF_INET, SOCK_DGRAM, 0)
        defer { close(silent) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        address.sin_port = server.port.bigEndian
        let isBound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(silent, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 }
        }
        try #require(isBound)
        let clock = ContinuousClock.now
        let client = try Client(keys, server) {
            $0.connectTimeoutSeconds = 60
            $0.answerTimeoutSeconds = 1
        }
        defer { client.finish() }
        #expect(client.waitForEnd() == .noAnswer)
        #expect(ContinuousClock.now - clock < .seconds(20))
        // The client did ask.
        var buffer = [UInt8](repeating: 0, count: 2_048)
        #expect(recv(silent, &buffer, buffer.count, MSG_DONTWAIT) > 0)
    }

    @Test(arguments: [false, true])
    func aStopWinsOverAnInvalidConfiguration(stops: Bool) throws {
        var callbacks = copenvpn_callbacks()
        let session = try #require(copenvpn_create(&callbacks))
        defer { copenvpn_free(session) }
        if stops { copenvpn_stop(session) }
        var options = copenvpn_options()
        #expect(copenvpn_prepare(session, &options) && !copenvpn_prepare(session, &options))
        #expect(copenvpn_run(session) == (stops ? COPENVPN_END_STOPPED : COPENVPN_END_INVALID_CONFIGURATION))
    }

    @Test func aRunNeedsWhatItIsPreparedWith() throws {
        var callbacks = copenvpn_callbacks()
        let session = try #require(copenvpn_create(&callbacks))
        defer { copenvpn_free(session) }
        #expect(copenvpn_run(session) == COPENVPN_END_OTHER)
    }

    /// With the server's own log line for each: the library repeats the words
    /// that the server sent.
    @Test(arguments: [
        ("a.invalid 255.255.255.255 vpn_gateway", true, nil), ("a.invalid 255.255.255.255 net_gateway", true, "a.invalid"),
        ("a.invalid 255.255.255.255 net_gateway", false, nil), ("VPN.example.com 255.255.255.255 net_gateway", true, nil),
    ] as [(String, Bool, String?)])
    func aRouteWithANameIsLeftOutOrEndsTheConnection(route: String, hasOtherRoute: Bool, range: String?) throws {
        let server = try TestServer(keys, options: ["push \"route \(route)\""] + (hasOtherRoute ? ["push \"route 203.0.113.0 255.255.255.0\""] : []))
        defer { server.stop() }
        let client = try Client(keys, server, host: "vpn.example.com")
        defer { client.finish() }
        if let range {
            #expect(client.waitForEnd() == .unreadableExclusion)
            #expect(client.connection.unreadableExclusion == range && client.networkReports == 0)
        } else {
            let report = try #require(client.waitForConnection()?.0)
            #expect(report.unreadableRoutes == 1)
            #expect(report.metadata.ipv4SplitInclude.count == (hasOtherRoute ? 2 : 1))
        }
    }

    @Test func aSecondRunDoesNothing() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        #expect(client.waitForConnection() != nil)
        #expect(client.connection.run(try client.request(keys, server)) == .other)
        client.connection.stop()
        #expect(client.waitForEnd() == .stopped)
    }

    /// Over TCP the client sees the restart at the closed connection.
    @Test(arguments: [false, true])
    func aReconnectNegotiatesAgainAndKeepsTheSettings(tcp: Bool) throws {
        let server = try TestServer(keys, tcp: tcp, options: tcp ? [] : ["explicit-exit-notify 1"])
        defer { server.stop() }
        let client = try Client(keys, server, tcp: tcp)
        defer { client.finish() }
        try #require(client.waitForConnection() != nil)
        server.restart()
        #expect(client.waitForSecondConnection())
        #expect(client.networkReports == 1)
    }

    /// Nobody tells the client. It notices the silence itself, tries until the
    /// server is back, and gets the same address, because the server replaces
    /// the earlier connection of the same certificate.
    @Test func aSilenceLeadsBackToAConnection() throws {
        let server = try TestServer(keys, oneClient: true, options: ["keepalive 1 3"])
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        try #require(client.waitForConnection() != nil)
        try #require(client.isStillInItsFirstConnection)
        server.freeze()
        #expect(client.waitForReconnecting())
        server.thaw()
        #expect(client.waitForSecondConnection())
        #expect(client.networkReports == 1)
    }

    /// Neither the file nor the server can switch the check off.
    @Test(arguments: [false, true])
    func aServerThatIsUsedInVainIsNoticedWithoutTheLibrarysCheck(pushed: Bool) throws {
        let server = try TestServer(keys, oneClient: true, pings: false, options: pushed ? ["push \"ping-restart 0\""] : [])
        defer { server.stop() }
        let client = try Client(keys, server) {
            if !pushed { $0.timing.pingRestart = 0 }
            $0.silenceTimeoutSeconds = 3
        }
        defer { client.finish() }
        try #require(client.waitForConnection() != nil)
        try #require(client.isStillInItsFirstConnection)
        server.freeze()
        try client.use(seconds: 15) { !client.isStillInItsFirstConnection }
        #expect(!client.isStillInItsFirstConnection)
        server.thaw()
        #expect(client.waitForSecondConnection())
        #expect(client.networkReports == 1)
    }

    /// Its server sends no pings, so nothing at all arrives. The library's own
    /// limit would be 40 seconds.
    @Test func aTunnelThatNobodyUsesStaysUp() throws {
        let server = try TestServer(keys, oneClient: true, pings: false)
        defer { server.stop() }
        let client = try Client(keys, server) { $0.silenceTimeoutSeconds = 3 }
        defer { client.finish() }
        try #require(client.waitForConnection() != nil)
        usleep(48_000_000)
        #expect(client.isStillInItsFirstConnection)
    }

    @Test func aServerThatPingsIsNotSilent() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        let client = try Client(keys, server) { $0.silenceTimeoutSeconds = 3 }
        defer { client.finish() }
        try #require(client.waitForConnection() != nil)
        try client.use(seconds: 8)
        #expect(client.isStillInItsFirstConnection)
    }

    /// The server works, only the machine that is asked does not answer.
    @Test func useInVainReconnectsOnlyOnce() throws {
        let server = try TestServer(keys, oneClient: true, pings: false)
        defer { server.stop() }
        let client = try Client(keys, server) { $0.silenceTimeoutSeconds = 3 }
        defer { client.finish() }
        try #require(client.waitForConnection() != nil)
        try client.use(seconds: 15) { client.connections > 1 }
        try #require(client.connections == 2)
        try client.use(seconds: 8)
        #expect(client.connections == 2)
        #expect(!client.hasEnded)
    }

    @Test(arguments: ["block-ipv6", "block-ipv4", "block-outside-dns"])
    func theWishToBlockOtherTrafficIsReported(option: String) throws {
        let server = try TestServer(keys, options: ["push \"\(option)\""])
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        let report = try #require(client.waitForConnection()?.0)
        #expect(report.wantsBlocking)
        #expect(report.otherOmissions == 0)
    }

    /// Where the Mac has slept since its start, the other clock is ahead.
    @Test func theLimitsUseTheClockThatStopsDuringSleep() {
        let before = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        let clock = copenvpn_clock_nanoseconds()
        #expect((before...clock_gettime_nsec_np(CLOCK_UPTIME_RAW)).contains(clock))
    }

    @Test func aReconnectWithAnotherCipherIsReported() throws {
        let server = try TestServer(keys, options: ["explicit-exit-notify 1"])
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        let first = try #require(client.waitForConnection()?.1)
        #expect(first.cipher == .aes256GCM)
        try server.reload(adding: "data-ciphers AES-128-GCM")
        #expect(client.waitForSecondConnection())
        #expect(client.newProtections.map(\.cipher) == [.aes128GCM])
        #expect(client.networkReports == 1)
    }

    /// The server answered before, but not in this reconnect.
    @Test func aReconnectWithoutAnAnswerEndsWithThatReason() throws {
        let server = try TestServer(keys)
        let client = try Client(keys, server) { $0.reconnectTimeoutSeconds = 3 }
        defer { client.finish() }
        #expect(client.waitForConnection() != nil)
        server.stop()
        let end = client.waitForEnd()
        #expect(end == .noAnswer || end == .unreachable)
    }

    /// Each client has two addresses here, so its own network is a /30, and
    /// the rest of the server's network needs a route.
    @Test func theOldTopologyGivesASmallNetwork() throws {
        let server = try TestServer(keys, options: ["topology net30", "push \"dhcp-option DNS 198.51.100.1\""])
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        let metadata = try #require(client.waitForConnection()?.0.metadata)
        #expect(metadata.ipv4?.netmask.rawValue == "255.255.255.252")
        let dns = try #require(metadata.dnsServers.first)
        #expect(metadata.ipv4SplitInclude.contains { $0.contains(dns) })
        #expect(metadata.ipv4SplitInclude.contains { $0.length == 30 })
    }

    @Test func aReconnectWithOtherSettingsEnds() throws {
        let server = try TestServer(keys, options: ["explicit-exit-notify 1"])
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        #expect(client.waitForConnection() != nil)
        try server.reload(adding: "push \"route 203.0.113.0 255.255.255.0\"")
        #expect(client.waitForEnd() == .settingsChanged)
        #expect(client.networkReports == 1)
    }

    /// The second half makes it an offer of everything. No route that is
    /// applied changes, so the connection stays.
    @Test func aReconnectWithOnlyAnotherOfferStays() throws {
        let server = try TestServer(keys, options: ["explicit-exit-notify 1", "push \"route 0.0.0.0 128.0.0.0\""])
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        #expect(client.waitForConnection()?.0.metadata.allTrafficIPv4 == AllTrafficOffer.none)
        try server.reload(adding: "push \"route 128.0.0.0 128.0.0.0\"")
        #expect(client.waitForSecondConnection())
        #expect(client.newOffers.map(\.allTrafficIPv4) == [.explicit])
        #expect(client.networkReports == 1)
    }

    /// The use of the server's routes is fixed for the whole connection. When
    /// they are not used, a new exclusion is only another setting.
    @Test(arguments: [true, false])
    func anExclusionThatComesWithAReconnectEnds(usesServerRoutes: Bool) throws {
        let server = try TestServer(keys, options: ["explicit-exit-notify 1", "push \"route 203.0.113.0 255.255.255.0\""])
        defer { server.stop() }
        let client = try Client(keys, server, usesServerRoutes: usesServerRoutes)
        defer { client.finish() }
        #expect(client.waitForConnection() != nil)
        try server.reload(adding: "push \"route a.invalid 255.255.255.255 net_gateway\"")
        #expect(client.waitForEnd() == (usesServerRoutes ? .unreadableExclusion : .settingsChanged))
        #expect(client.networkReports == 1)
    }

    /// The routes are reported as they came, whoever applies them.
    @Test func withoutTheServersRoutesAnUnreadableExclusionIsCounted() throws {
        let server = try TestServer(keys, options: [
            "push \"route 203.0.113.0 255.255.255.0\"", "push \"route a.invalid 255.255.255.255 net_gateway\"",
        ])
        defer { server.stop() }
        let client = try Client(keys, server, usesServerRoutes: false)
        defer { client.finish() }
        let report = try #require(client.waitForConnection()?.0)
        #expect(report.unreadableRoutes == 1)
        #expect(report.metadata.ipv4SplitInclude.contains { $0.rawValue == "203.0.113.0/24" })
    }

    @Test func aServerThatNeedsDNSSECIsLeftOut() throws {
        let server = try TestServer(keys, options: [
            "push \"dns server 1 address 198.51.100.53\"", "push \"dns server 1 dnssec yes\"",
            "push \"dns search-domains corp.example.com\"",
        ])
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        let report = try #require(client.waitForConnection()?.0)
        #expect(report.metadata.dnsServers.isEmpty)
        #expect(report.metadata.splitDNSDomains.isEmpty)
        #expect(report.metadata.overflow == [.dnsServers, .splitDNSDomains])
    }

    @Test func aServersOwnNamesAreNotMixedWithSearchDomains() throws {
        let server = try TestServer(keys, options: [
            "push \"dns server 1 address 198.51.100.53\"", "push \"dns server 1 resolve-domains corp.example.com\"",
            "push \"dns search-domains other.example.com\"",
        ])
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        let report = try #require(client.waitForConnection()?.0)
        #expect(report.metadata.splitDNSDomains.map(\.rawValue) == ["corp.example.com"])
        #expect(report.metadata.overflow == .splitDNSDomains)
    }

    /// In a process of its own: other suites open descriptors meanwhile.
    @Test func noDescriptorIsLeftOpen() async {
        await #expect(processExitsWith: .success) {
            let keys = try TestKeys()
            defer { keys.remove() }
            let server = try TestServer(keys)
            defer { server.stop() }
            // The lowest count of half a second: a connection's thread gives up
            // the last ones a moment after its end.
            func openDescriptors() -> Int {
                (0..<25).map { _ in
                    usleep(20_000)
                    return (0..<Int32(1_024)).count { fcntl($0, F_GETFD) != -1 }
                }.min() ?? 0
            }
            func once() throws {
                let client = try Client(keys, server)
                defer { client.finish() }
                try #require(client.waitForConnection() != nil)
            }
            try once()
            let before = openDescriptors()
            for _ in 0..<3 { try once() }
            // The count sees one that is left open.
            let one = open("/dev/null", O_RDONLY | O_CLOEXEC)
            try #require(one >= 0 && openDescriptors() > before)
            close(one)
            try #require(openDescriptors() <= before)
        }
    }
}
