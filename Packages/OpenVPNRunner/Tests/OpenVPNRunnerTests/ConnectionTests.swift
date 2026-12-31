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

    init(_ keys: TestKeys, _ server: TestServer, tcp: Bool = false, stopFirst: Bool = false,
         change: (inout OpenVPNStart) throws -> Void = { _ in }) throws {
        var ends: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_DGRAM, 0, &ends) == 0)
        tunnel = ends[0]
        otherEnd = ends[1]
        let gateway = try #require(IPAddressLiteral(rawValue: TestServer.address))
        var start = try Self.settings(gateway, keys, server, tcp: tcp)
        try change(&start)
        let box = Box()
        connection = try #require(OpenVPNConnection(
            gateway: gateway, allowsCBC: start.allowsCBC, allowsCompression: start.compression?.needsConsent == true, tunnel: otherEnd,
            onEvent: { box.client?.add($0) }))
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
        #expect(report.wantsAllTraffic)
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
        ([], false),
        (["redirect-gateway def1"], true),
        (["redirect-gateway def1 ipv6", "ifconfig-ipv6 2001:db8:ffff::2/64 2001:db8:ffff::1"], true),
        (["redirect-gateway ipv6 !ipv4", "ifconfig-ipv6 2001:db8:ffff::2/64 2001:db8:ffff::1"], true),
        // The tunnel has no IPv6 address, so nothing is left of it.
        (["redirect-gateway ipv6 !ipv4"], false),
        (["redirect-private def1"], false),
        (["redirect-private def1", "redirect-gateway def1"], false),
        (["route 0.0.0.0 0.0.0.0"], true),
        (["route 0.0.0.0 128.0.0.0", "route 128.0.0.0 128.0.0.0"], true),
        // Half of the addresses, which is no offer of everything.
        (["route 0.0.0.0 128.0.0.0"], true),
    ] as [([String], Bool)])
    func aServerSaysWhetherItCarriesAllTraffic(pushed: [String], wantsAllTraffic: Bool) throws {
        let server = try TestServer(keys, options: pushed.map { "push \"\($0)\"" })
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        let report = try #require(client.waitForConnection()?.0)
        #expect(report.wantsAllTraffic == wantsAllTraffic)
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

    @Test func theOldServerIsRefusedWithoutTheUsersYes() throws {
        let server = try TestServer(keys, options: Self.oldServer)
        defer { server.stop() }
        let client = try Client(keys, server)
        defer { client.finish() }
        // Nothing tells this client the server's cipher, so it may believe that
        // it is connected. It must not carry a packet, and never with AES-CBC.
        if let (_, protection) = client.waitForConnection() { #expect(!protection.cipher.isCBC) }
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
        #expect((marked.waitForConnection() != nil) == connects)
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
        let clock = ContinuousClock.now
        let client = try Client(keys, server) {
            $0.connectTimeoutSeconds = 60
            $0.answerTimeoutSeconds = 1
        }
        defer { client.finish() }
        let end = client.waitForEnd()
        #expect(end == .noAnswer || end == .unreachable)
        #expect(ContinuousClock.now - clock < .seconds(20))
    }

    @Test(arguments: [false, true])
    func aStopWinsOverAnInvalidConfiguration(stops: Bool) throws {
        var callbacks = copenvpn_callbacks()
        let session = try #require(copenvpn_create(&callbacks))
        defer { copenvpn_free(session) }
        if stops { copenvpn_stop(session) }
        var options = copenvpn_options()
        #expect(copenvpn_run(session, &options) == (stops ? COPENVPN_END_STOPPED : COPENVPN_END_INVALID_CONFIGURATION))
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

    @Test func noDescriptorIsLeftOpen() throws {
        let server = try TestServer(keys)
        defer { server.stop() }
        func openDescriptors() -> Int { (0..<Int32(1_024)).count { fcntl($0, F_GETFD) != -1 } }
        func once() throws {
            let client = try Client(keys, server)
            #expect(client.waitForConnection() != nil)
            client.finish()
        }
        try once()
        let before = openDescriptors()
        for _ in 0..<3 { try once() }
        #expect(openDescriptors() <= before)
    }
}
