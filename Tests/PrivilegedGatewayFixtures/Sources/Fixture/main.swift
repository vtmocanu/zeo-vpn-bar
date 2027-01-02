import Darwin
import Foundation

#if DEBUG
import LiveFixtureGateway
import OpenConnectRunnerTestSupport
import PrivilegedLaneProtocol
import ProfileStore
import VPNCore
@testable import OpenConnectRunnerCore

enum FixtureFailure: Error { case configuration, gateway, protocolViolation }
enum FixtureRole: String {
    case selfTest = "--self-test", serve = "--serve", routeProbe = "--route-probe", serveLive = "--serve-live"
    case setupLive = "--setup-live"
}

func emit(_ status: String, _ reason: String) {
    // Callers supply only fixed case/status/reason identifiers.
    print("{\"caseID\":\"desktop-gateway\",\"reason\":\"\(reason)\",\"status\":\"\(status)\"}")
}

/// The split includes the S7 route cases may ask the fixture to push: a
/// closed set of documentation prefixes, four IPv4 and one IPv6 (PRD #4).
/// The /26 lies inside the third /24, so two profiles can cover one address
/// with different keys (the M2 shared-protection case). The /27 at .32 covers
/// the same documentation resolver (.53) under a third key, so the M2
/// re-point case's second profile still needs the protection on its own.
enum FixtureSplitInclude: String, Decodable, CaseIterable {
    /// The scoped-DNS cases' include (M3 D3c): it routes slot A's resolver.
    case firstDocumentation = "192.0.2.0/24"
    case secondDocumentation = "198.51.100.0/24"
    case thirdDocumentation = "203.0.113.0/24"
    case ipv6Documentation = "2001:db8:1::/64"
    case thirdDocumentationLow = "203.0.113.0/26"
    case thirdDocumentationUpper = "203.0.113.32/27"
    /// The CSTP header value: a dotted netmask for IPv4 as gateways send it,
    /// a prefix length for IPv6.
    var header: String {
        switch self {
        case .firstDocumentation: "X-CSTP-Split-Include: 192.0.2.0/255.255.255.0\r\n"
        case .secondDocumentation: "X-CSTP-Split-Include: 198.51.100.0/255.255.255.0\r\n"
        case .thirdDocumentation: "X-CSTP-Split-Include: 203.0.113.0/255.255.255.0\r\n"
        case .ipv6Documentation: "X-CSTP-Split-Include: 2001:db8:1::/64\r\n"
        case .thirdDocumentationLow: "X-CSTP-Split-Include: 203.0.113.0/255.255.255.192\r\n"
        case .thirdDocumentationUpper: "X-CSTP-Split-Include: 203.0.113.32/255.255.255.224\r\n"
        }
    }
    /// The IPv6 tunnel assignment, sent only when an IPv6 include is pushed.
    static let ipv6AddressHeader = "X-CSTP-Address-IP6: 2001:db8::10/64\r\n"
    static func headers(_ includes: [FixtureSplitInclude]) -> String {
        (includes.contains(.ipv6Documentation) ? ipv6AddressHeader : "") + includes.map(\.header).joined()
    }
}

/// The IPv4 tunnel assignment: a closed set, so two fixtures serving two
/// concurrent profiles (the M2 cases) never assign one address twice.
enum FixtureTunnelAddress: String, Decodable, CaseIterable {
    case first = "192.0.2.10"
    case second = "192.0.2.11"
    case third = "192.0.2.12"
}

struct GatewaySetup: Decodable {
    let directory: String
    let clientCertificate: Bool
    var certificateMode: SyntheticCertificateMode? = nil
    /// Absent for every existing case: no split include is pushed.
    var splitIncludes: [FixtureSplitInclude]? = nil
    /// Absent for every existing case: 192.0.2.10. Only beside split includes.
    var tunnelAddress: FixtureTunnelAddress? = nil
    /// Absent for every existing case: no DNS is pushed. True pushes slot
    /// A's fixed scoped DNS (M3 D3c), only beside the include that routes
    /// its server.
    var fixtureDNS: Bool? = nil
    /// Measurement 18 only: answer the pushed scoped DNS from inside the
    /// tunnel and report each answered nonce to the lane. Only `true`, only
    /// beside `fixtureDNS`.
    var answerDNS: Bool? = nil
    /// Only `true`, only beside `fixtureDNS` or a tunnel address: hold the tunnel for up to
    /// eleven minutes instead of two.
    var longHold: Bool? = nil
    /// Only `true`, only beside split includes: once the client connects
    /// anew, leave that connection unanswered until the client gives it up,
    /// answer the next one, and report the marker the lane sends then.
    var freezes: Bool? = nil
    /// Only `true`, only beside `fixtureDNS`, for one connection: answer from
    /// inside the tunnel, and stop and go on as the lane says (`SilentDNSWord`).
    var silencesDNS: Bool? = nil
    /// Only beside `fixtureDNS`: take this many connections one after the
    /// other, each with its own sign-in, the next one when the lane says so.
    var connections: Int? = nil
    /// Only `true`, only beside the include that routes its server: answer
    /// `FixtureCheckQuestion` from inside the tunnel and nothing else. No DNS
    /// is pushed.
    var answersCheck: Bool? = nil
    /// PRD #138's root case: these servers are inside the tunnel, beside the
    /// question of `answersCheck`. What they see goes to the lane.
    var website: WebsiteCheckServers? = nil
    /// The lane's word for the next connection, and how long it may take: it
    /// watches for up to two minutes what a connection leaves behind.
    static let nextConnection = "next-connection", untilNext = Duration.seconds(240)
    var assignedAddress: FixtureTunnelAddress { tunnelAddress ?? .first }
    /// The scoped DNS the D3c cases push: one documentation server and one
    /// `.test` domain, the same tuple as the live fixture's slot A.
    static let fixtureDNSHeaders = "X-CSTP-DNS: 192.0.2.53\r\nX-CSTP-Split-DNS: a.fixture.test\r\n"
    static func decode(_ body: Data) throws -> GatewaySetup {
        guard let fields = try JSONSerialization.jsonObject(with: body) as? [String: Any],
              Set(fields.keys).isSubset(of: ["directory", "clientCertificate", "certificateMode", "splitIncludes", "tunnelAddress",
                                             "fixtureDNS", "answerDNS", "longHold", "freezes", "silencesDNS", "connections", "answersCheck", "website"])
        else { throw FixtureFailure.configuration }
        let setup = try JSONDecoder().decode(Self.self, from: body)
        guard setup.directory.hasPrefix("/"), !setup.directory.contains("\0"),
              setup.certificateMode == nil || setup.clientCertificate,
              setup.tunnelAddress == nil || setup.splitIncludes != nil,
              setup.fixtureDNS == nil || setup.fixtureDNS == true && setup.splitIncludes?.contains(.firstDocumentation) == true,
              setup.longHold == nil || setup.longHold == true && (setup.fixtureDNS == true || setup.tunnelAddress != nil),
              setup.freezes == nil || setup.freezes == true && setup.splitIncludes != nil && setup.fixtureDNS == nil
                && setup.certificateMode == nil,
              setup.silencesDNS == nil || setup.silencesDNS == true && setup.fixtureDNS == true && setup.answerDNS == nil
                && setup.connections == nil,
              setup.connections == nil || (2...4).contains(setup.connections ?? 0) && setup.fixtureDNS == true && setup.answerDNS == nil,
              setup.answersCheck == nil || setup.answersCheck == true && setup.splitIncludes?.contains(.secondDocumentation) == true
                && setup.fixtureDNS == nil && setup.freezes == nil,
              setup.website == nil || setup.website?.isValid == true && setup.splitIncludes != nil && setup.fixtureDNS == nil
                && setup.freezes == nil && setup.answersCheck == nil,
              setup.answerDNS == nil || setup.answerDNS == true && setup.fixtureDNS == true else {
            throw FixtureFailure.configuration
        }
        if let includes = setup.splitIncludes {
            // At least one, each at most once, and never combined with a certificate fault mode.
            guard !includes.isEmpty, Set(includes).count == includes.count, setup.certificateMode == nil else {
                throw FixtureFailure.configuration
            }
        }
        var info = stat()
        guard lstat(setup.directory, &info) == 0, info.st_mode & S_IFMT == S_IFDIR,
              info.st_uid == getuid(), info.st_mode & 0o077 == 0 else { throw FixtureFailure.configuration }
        return setup
    }
}

struct GatewayReady: Encodable {
    let host: String
    let port: UInt16
    let pin: String
    let identityFile: String?
}

/// Measurement 18 and PRD #53's root case: answers `dns` inside the tunnel until the
/// lane's stop arrives on descriptor 3 (which also interrupts a partial
/// frame), the client disconnects, or the connection ends. A receipt goes
/// to the lane only after its whole reply frame was sent. Any failure ends
/// the fixture with an error, so no evidence is silently lost.
func answerTunnelDNS(_ gateway: OpaquePointer, address: String, dns: LiveSlotDNS?, limits: FixtureTunnelDNS.Limits = .fixture,
                     pages: LiveTunnelPages? = nil) throws {
    guard fake_gateway_data_phase(gateway) == 0, let dns else { throw FixtureFailure.gateway }
    let base = LiveSlotConfiguration.slotA
    let slot = LiveSlotConfiguration(name: base.name, port: base.port, username: base.username, password: base.password,
        address: address, netmask: base.netmask, splitInclude: base.splitInclude, serverKeyFile: base.serverKeyFile,
        caKeyFile: base.caKeyFile, dns: dns)
    let end = FixtureTunnelDNS.run(slot: slot, limits: limits,
        now: { Int64(clock_gettime_nsec_np(CLOCK_MONOTONIC_RAW) / 1_000_000) },
        receive: { count, timeout in
            var buffer = [UInt8](repeating: 0, count: count)
            let result = fake_gateway_data_recv(gateway, &buffer, UInt32(count), Int32(clamping: timeout), 3)
            switch result {
            case let n where n > 0: return .bytes(Array(buffer[..<Int(n)]))
            case 0: return .closed
            case -ECANCELED: return .stopped
            case -ETIMEDOUT: return .timedOut
            default: return .failed
            }
        },
        send: { bytes in
            switch fake_gateway_data_send(gateway, bytes, UInt32(bytes.count), 5_000, 3) {
            case 0: return .sent
            case -ECANCELED: return .stopped
            default: return .failed
            }
        },
        event: { event in
            let receipt: FixtureDNSReceipt
            switch event {
            case .answered(let nonce): receipt = .answered(nonce: nonce)
            case .exhausted: receipt = .exhausted
            }
            return (try? LaneMessage(kind: .progress, body: receipt.body).write(to: 3)) != nil
        },
        pages: pages,
        seen: { seen in
            guard let body = try? JSONEncoder().encode(WebsiteCheckReport(seen)) else { return false }
            return (try? LaneMessage(kind: .progress, body: body).write(to: 3)) != nil
        })
    switch end {
    case .stopped, .disconnected, .closed: return
    case .idle, .frameTimedOut, .invalidFrame, .receiveFailed, .sendFailed, .receiptFailed: throw FixtureFailure.gateway
    }
}

extension WebsiteCheckReport {
    init(_ report: LiveTunnelPages.Report) {
        let (event, detail): (Event, String) = switch report.seen {
        case .opened: (.opened, "")
        case .began: (.began, "")
        case .hello(let name): (.hello, name)
        case .certificateArrived: (.certificateArrived, "")
        case .afterCertificate(let bytes): (.afterCertificate, String(bytes))
        case .certificateAccepted: (.certificateAccepted, "")
        case .request(let host): (.request, host)
        case .afterRequest(let bytes): (.afterRequest, String(bytes))
        case .more: (.more, "")
        case .repeated: (.repeated, "")
        case .clientFinished: (.clientFinished, "")
        case .reset: (.reset, "")
        case .closed: (.closed, "")
        case .failed(let failure): (.failed, "\(failure)")
        case .refused(let code): (.refused, String(code))
        }
        self.init(address: report.address.map(String.init).joined(separator: "."), event: event, detail: detail, taken: report.taken)
    }
}

/// The servers of PRD #138's root case, made for this process only. Keys and
/// certificates stay in memory; the lane gets the certificates.
func makePages(_ wanted: WebsiteCheckServers, client: String, tell: (WebsiteCheckCertificates) throws -> Void) throws -> LiveTunnelPages {
    guard let client = WebsiteCheckServers.bytes(client) else { throw FixtureFailure.configuration }
    let issuer = try LivePageIssuer()
    var servers: [[UInt8]: LiveTunnelPages.Server] = [:]
    for server in wanted.servers {
        guard let address = WebsiteCheckServers.bytes(server.address) else { throw FixtureFailure.configuration }
        if server.behaviour == .silent { servers[address] = .silent; continue }
        let page = try LivePage(server.name, from: issuer, addresses: .init(issuer: server.issuer, state: server.state, list: server.list),
                                leavesIssuerOut: server.behaviour == .pageWithoutIssuer)
        try tell(WebsiteCheckCertificates(address: server.address, root: Data(page.copy(.root)), issuer: Data(page.copy(.issuer)),
                                          server: Data(page.copy(.server))))
        if server.behaviour != .certificateOnly { servers[address] = .page(page) }
    }
    return LiveTunnelPages(client: client, servers: servers)
}

/// How reading the tunnel ended.
enum TunnelDrain: Equatable {
    /// The marker came through it.
    case marker
    /// The client closed or broke the connection.
    case closed
    /// The lane spoke first: its stop follows.
    case stopped

    /// The frozen-VPN case's limits. The lane's own are shorter, so it says
    /// what was missing before this fixture gives up.
    static let untilAsked = Duration.seconds(150), whileHeld = Duration.seconds(200), forMarker = Duration.seconds(60)
    static let forRequest = Duration.seconds(30)

    /// Reads what the client sends until one of these ends. Throws when
    /// `limit` is over or the read itself fails.
    static func run(limit: Duration, marker: String? = nil, receive: (inout [UInt8]) -> Int32) throws -> TunnelDrain {
        let deadline = ContinuousClock.now.advanced(by: limit), wanted = marker.map { Array($0.utf8) }
        var recent: [UInt8] = []
        while ContinuousClock.now < deadline {
            var buffer = [UInt8](repeating: 0, count: 4_096)
            let count = receive(&buffer)
            switch count {
            case -ETIMEDOUT: continue
            case -ECANCELED: return .stopped
            case 0, -EPROTO: return .closed
            case 1...Int32(buffer.count): break
            default: throw FixtureFailure.gateway
            }
            guard let wanted else { continue }
            recent = Array((recent + buffer.prefix(Int(count))).suffix(8_192))
            guard recent.count >= wanted.count else { continue }
            if recent.indices.dropLast(wanted.count - 1).contains(where: { recent[$0..<($0 + wanted.count)].elementsEqual(wanted) }) { return .marker }
        }
        throw FixtureFailure.gateway
    }

    static func selfTest() throws {
        /// Gives the pieces one by one, then `end`.
        func drain(_ pieces: [[UInt8]], end: Int32, marker: String? = "marker") -> TunnelDrain? {
            var pieces = pieces
            return try? run(limit: .milliseconds(200), marker: marker) { buffer in
                guard !pieces.isEmpty else { return end }
                let piece = pieces.removeFirst()
                buffer.replaceSubrange(0..<piece.count, with: piece)
                return Int32(piece.count)
            }
        }
        let text = Array("xmarkerx".utf8)
        guard drain([text], end: 0) == .marker, drain([Array(text.prefix(4)), Array(text.suffix(4))], end: 0) == .marker,
              drain([], end: 0) == .closed, drain([Array("marke".utf8)], end: 0) == .closed, drain([Array("marke".utf8)], end: -EPROTO) == .closed,
              drain([text], end: 0, marker: nil) == .closed, drain([], end: -ECANCELED) == .stopped,
              drain([], end: -ETIMEDOUT) == nil, drain([], end: -EINVAL) == nil else { throw FixtureFailure.protocolViolation }
    }
}

/// The frozen-VPN case, after its tunnel stands: the first new connection
/// gets no answer to its tunnel request, the second one does.
func serveFreeze(_ gateway: OpaquePointer, headers: String) throws {
    func drain(_ limit: Duration, marker: String? = nil) throws -> TunnelDrain {
        try TunnelDrain.run(limit: limit, marker: marker) { fake_gateway_data_recv(gateway, &$0, UInt32($0.count), 1_000, 3) }
    }
    func nextTunnelRequest() throws {
        // One call waits ten seconds for a connection; none starts later.
        let deadline = ContinuousClock.now.advanced(by: TunnelDrain.forRequest)
        var result = fake_gateway_read_request(gateway)
        while result == -ETIMEDOUT && ContinuousClock.now < deadline { result = fake_gateway_read_request(gateway) }
        guard result == 0, fake_gateway_request_contains(gateway, "CONNECT /CSCOSSLC/tunnel") == 1,
              fake_gateway_request_contains(gateway, "fixture-cookie") == 1 else { throw FixtureFailure.gateway }
    }
    func progress(_ code: String) throws { try LaneMessage(kind: .progress, body: Data(code.utf8)).write(to: 3) }
    guard fake_gateway_data_phase(gateway) == 0 else { throw FixtureFailure.gateway }
    guard try drain(TunnelDrain.untilAsked) == .closed else { return }
    try nextTunnelRequest()
    try progress("reconnect-held")
    guard fake_gateway_data_phase(gateway) == 0 else { throw FixtureFailure.gateway }
    guard try drain(TunnelDrain.whileHeld) == .closed else { return }
    try nextTunnelRequest()
    guard headers.withCString({ fake_gateway_cstp_response(gateway, 200, $0) }) == 0,
          fake_gateway_data_phase(gateway) == 0 else { throw FixtureFailure.gateway }
    try progress("tunnel-reconnected")
    switch try drain(TunnelDrain.forMarker, marker: FixtureFreezeMarker.text) {
    case .marker: try progress("marker-received")
    case .closed: throw FixtureFailure.gateway
    case .stopped: break
    }
}

/// The lane starts the program that signs in only after this gateway is ready,
/// and that start can take longer on a busy Mac than one wait for a client, ten
/// seconds. Only "nobody came" is waited for again, and only until `patience`
/// is over; then it is the result.
func firstRequest(patience: Duration = .seconds(30), now: () -> ContinuousClock.Instant = { .now },
                  read: () -> Int32, stage: () -> Int32) -> Int32 {
    let deadline = now().advanced(by: patience)
    while true {
        let result = read()
        guard result == -ETIMEDOUT, stage() == 1, now() < deadline else { return result }
    }
}

func firstRequestSelfTest() throws {
    /// How often the gateway waited, and with what it ended.
    func waits(_ results: [(result: Int32, stage: Int32)]) -> (Int, Int32) {
        var count = 0, time = ContinuousClock.now
        let end = firstRequest(now: { time }, read: {
            count += 1
            time = time.advanced(by: .seconds(10))
            return results[min(count, results.count) - 1].result
        }, stage: { results[min(count, results.count) - 1].stage })
        return (count, end)
    }
    guard waits([(-ETIMEDOUT, 1)]) == (3, -ETIMEDOUT), waits([(-ETIMEDOUT, 1), (0, 4)]) == (2, 0), waits([(0, 4)]) == (1, 0),
          // A client that came and said nothing, or went away, is no second chance.
          waits([(-ETIMEDOUT, 3)]) == (1, -ETIMEDOUT), waits([(-ETIMEDOUT, 1), (-110, 3)]) == (2, -110) else {
        throw FixtureFailure.protocolViolation
    }
}

/// Takes one connection's sign-in and its tunnel request, and nothing else: a
/// connection that does not bring the next request ends the gateway. It throws
/// what it saw, so that the lane's record has it.
func signIn(_ gateway: OpaquePointer, connection: Int) throws {
    let login = """
    <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">
    <auth id="main"><form method="post" action="/">
    <input type="text" name="username" label="User"/>
    <input type="password" name="password" label="Password"/>
    </form></auth></config-auth>
    """
    let complete = """
    <config-auth client="vpn" type="complete" aggregate-auth-version="2">
    <session-token>fixture-cookie</session-token><auth id="success"/></config-auth>
    """
    func next(_ request: Int) throws {
        let result = request == 1 ? firstRequest(read: { fake_gateway_read_request(gateway) }, stage: { fake_gateway_stage(gateway) })
            : fake_gateway_read_request(gateway)
        guard result != 0 else { return }
        let step: GatewayEnding.Step = switch fake_gateway_stage(gateway) {
        case 1: .nobodyCame
        case 2, 3: .noTLS
        default: .noRequest
        }
        throw GatewayEnding(connection: connection, request: request, step: step, code: result)
    }
    for (request, response) in [(1, login), (2, complete)] {
        try next(request)
        let result = response.withCString { fake_gateway_respond(gateway, $0) }
        guard result == 0 else { throw GatewayEnding(connection: connection, request: request, step: .answer, code: result) }
    }
    try next(3)
    guard fake_gateway_request_contains(gateway, "CONNECT /CSCOSSLC/tunnel") == 1,
          fake_gateway_request_contains(gateway, "fixture-cookie") == 1 else {
        throw GatewayEnding(connection: connection, request: 3, step: .otherRequest)
    }
}

/// A connection that is opened and closed without a byte, before the client's,
/// ends the sign-in with exactly this.
func signInSelfTest() throws {
    var error: Int32 = 0
    guard let gateway = fake_gateway_new_rsa(&error) else { throw FixtureFailure.gateway }
    defer { fake_gateway_free(gateway) }
    let stray = socket(AF_INET, SOCK_STREAM, 0)
    guard stray >= 0 else { throw FixtureFailure.gateway }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = fake_gateway_port(gateway).bigEndian
    address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
    let connected = withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(stray, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    close(stray)
    guard connected == 0 else { throw FixtureFailure.gateway }
    do { try signIn(gateway, connection: 4) } catch let ending as GatewayEnding {
        guard ending.connection == 4, ending.request == 1, ending.step == .noTLS, ending.code != 0 else { throw FixtureFailure.protocolViolation }
        return
    }
    throw FixtureFailure.protocolViolation
}

/// PRD #4's case for a DNS server that stops answering. Serves the one
/// connection until the client leaves or the lane stops it; true when the
/// lane's stop was read here. A client that connects anew is not served, so
/// the lane's next word then gets no answer.
func serveSilentDNS(_ gateway: OpaquePointer, address: String) throws -> Bool {
    guard fake_gateway_data_phase(gateway) == 0, let dns = LiveSlotConfiguration.pushedDNS["A"],
          let inside = FixtureSilentDNS(client: address, dns: dns) else { throw FixtureFailure.gateway }
    let deadline = ContinuousClock.now.advanced(by: .seconds(600))
    var isStopped = false
    func follow() -> Bool {
        guard let message = try? LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(5))) else { return false }
        if message.kind == .stop {
            isStopped = true
            return true
        }
        guard message.kind == .progress, let word = SilentDNSWord(message.body) else { return false }
        switch word {
        case .silent: inside.isSilent = true
        case .answers: inside.isSilent = false
        case .tell: break
        }
        return (try? LaneMessage(kind: .setup, body: JSONEncoder().encode(inside.told)).write(to: 3)) != nil
    }
    let end = inside.run(receive: { count in
        var buffer = [UInt8](repeating: 0, count: count)
        while ContinuousClock.now < deadline {
            let result = fake_gateway_data_recv(gateway, &buffer, UInt32(count), 1_000, 3)
            switch result {
            case 1...Int32(count): return .bytes(Array(buffer[..<Int(result)]))
            case 0, -EPROTO: return .closed
            case -ETIMEDOUT: continue
            // The lane spoke. Nothing of the tunnel was read by this call.
            case -ECANCELED:
                guard follow() else { return .failed }
                if isStopped { return .stopped }
            default: return .failed
            }
        }
        return .timedOut
    }, send: {
        // Without the lane's channel: a word must not cut a frame in two.
        fake_gateway_data_send(gateway, $0, UInt32($0.count), 5_000, -1) == 0
    })
    switch end {
    case .stopped:
        try LaneMessage.requireEnd(from: 3)
        fake_gateway_close_connection(gateway)
        return true
    case .disconnected, .closed: return false
    case .idle, .frameTimedOut, .invalidFrame, .receiveFailed, .sendFailed, .receiptFailed: throw FixtureFailure.gateway
    }
}

func serve(_ setup: GatewaySetup) throws {
    var error: Int32 = 0
    guard let gateway = fake_gateway_new_rsa(&error) else { throw FixtureFailure.gateway }
    defer { fake_gateway_free(gateway) }
    let encrypted = URL(fileURLWithPath: setup.directory).appendingPathComponent("fixture.p12")
    defer { if setup.clientCertificate { try? FileManager.default.removeItem(at: encrypted) } }
    if setup.clientCertificate {
        let result = encrypted.path.withCString { path in
            "fixture-passphrase".withCString { fake_gateway_require_legacy_identity(gateway, path, $0) }
        }
        guard result == 0 else { throw FixtureFailure.gateway }
    }
    let ready = GatewayReady(host: String(cString: fake_gateway_host(gateway)),
        port: fake_gateway_port(gateway), pin: String(cString: fake_gateway_pin(gateway)),
        identityFile: setup.clientCertificate ? encrypted.path : nil)
    try LaneMessage(kind: .setup, body: JSONEncoder().encode(ready)).write(to: 3)
    func stop() throws {
        let message = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(setup.longHold == true ? 660 : 120)))
        guard message.kind == .stop else { throw FixtureFailure.protocolViolation }
        try LaneMessage.requireEnd(from: 3)
        fake_gateway_close_connection(gateway)
    }
    if setup.certificateMode == .wrongPassphrase {
        let result = fake_gateway_read_request(gateway)
        guard result < 0, fake_gateway_client_authenticated(gateway) == 0,
              fake_gateway_request_bytes(gateway) == 0 else { throw FixtureFailure.gateway }
        try LaneMessage(kind: .progress, body: Data("certificate-rejected-at-fixture".utf8)).write(to: 3)
        try stop()
        return
    }
    try signIn(gateway, connection: 1)
    if setup.certificateMode == .helperCrash {
        guard fake_gateway_client_authenticated(gateway) == 1 else { throw FixtureFailure.gateway }
        try LaneMessage(kind: .progress, body: Data("cstp-connect-held".utf8)).write(to: 3)
        // Do not return the CSTP response or close TLS early: that would mask
        // the control-EOF property. AuthControl:151-179 cancels/shuts the owned
        // socket; TunnelSession:53-68 checks cancellation before tlsConnected.
        try stop()
        return
    }
    let headers = """
    X-CSTP-Version: 1\r
    X-CSTP-Address: \(setup.assignedAddress.rawValue)\r
    X-CSTP-Netmask: 255.255.255.0\r
    X-CSTP-MTU: 1400\r
    X-CSTP-Keepalive: 60\r
    X-CSTP-DPD: 60\r

    """ + FixtureSplitInclude.headers(setup.splitIncludes ?? []) + (setup.fixtureDNS == true ? GatewaySetup.fixtureDNSHeaders : "")
    guard headers.withCString({ fake_gateway_cstp_response(gateway, 200, $0) }) == 0 else { throw FixtureFailure.gateway }
    try LaneMessage(kind: .progress, body: Data("tunnel-established".utf8)).write(to: 3)
    for connection in 2..<((setup.connections ?? 1) + 1) {
        let word = try? LaneMessage.read(from: 3, deadline: .now.advanced(by: GatewaySetup.untilNext))
        guard let word, word.kind == .progress, word.body == Data(GatewaySetup.nextConnection.utf8) else {
            throw GatewayEnding(connection: connection, request: 0, step: .noWord)
        }
        try signIn(gateway, connection: connection)
        guard headers.withCString({ fake_gateway_cstp_response(gateway, 200, $0) }) == 0 else { throw FixtureFailure.gateway }
        try LaneMessage(kind: .progress, body: Data("tunnel-established".utf8)).write(to: 3)
    }
    if setup.answerDNS == true {
        try answerTunnelDNS(gateway, address: setup.assignedAddress.rawValue, dns: LiveSlotConfiguration.pushedDNS["A"])
        try stop()
        return
    }
    if setup.silencesDNS == true {
        if try !serveSilentDNS(gateway, address: setup.assignedAddress.rawValue) { try stop() }
        return
    }
    if let website = setup.website {
        let pages = try makePages(website, client: setup.assignedAddress.rawValue) {
            try LaneMessage(kind: .setup, body: JSONEncoder().encode($0)).write(to: 3)
        }
        // Whole packets, up to the tunnel's MTU. The question still works beside them.
        try answerTunnelDNS(gateway, address: setup.assignedAddress.rawValue,
            dns: LiveSlotDNS(server: FixtureCheckQuestion.server, domain: FixtureCheckQuestion.domain, answer: FixtureCheckQuestion.answer),
            limits: .init(idleMilliseconds: 180_000, frameMilliseconds: 2_000, maximumFrameBytes: 1_400), pages: pages)
        try stop()
        return
    }
    if setup.answersCheck == true {
        // Other packets of the case are read too, up to the tunnel's MTU.
        try answerTunnelDNS(gateway, address: setup.assignedAddress.rawValue,
            dns: LiveSlotDNS(server: FixtureCheckQuestion.server, domain: FixtureCheckQuestion.domain, answer: FixtureCheckQuestion.answer),
            limits: .init(idleMilliseconds: 180_000, frameMilliseconds: 2_000, maximumFrameBytes: 1_500))
        try stop()
        return
    }
    if setup.freezes == true {
        try serveFreeze(gateway, headers: headers)
        try stop()
        return
    }
    if setup.certificateMode == .reconnect {
        let trigger = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(30)))
        guard trigger.kind == .progress, trigger.body == Data("reconnect".utf8) else { throw FixtureFailure.protocolViolation }
        fake_gateway_close_connection(gateway)
        guard fake_gateway_read_request(gateway) == 0,
              fake_gateway_client_authenticated(gateway) == 1,
              fake_gateway_request_contains(gateway, "CONNECT /CSCOSSLC/tunnel") == 1,
              fake_gateway_request_contains(gateway, "fixture-cookie") == 1 else { throw FixtureFailure.gateway }
        try LaneMessage(kind: .progress, body: Data("reconnect-authenticated".utf8)).write(to: 3)
        let finish = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(30)))
        guard finish.kind == .progress, finish.body == Data("finish-reconnect".utf8) else { throw FixtureFailure.protocolViolation }
        guard headers.withCString({ fake_gateway_cstp_response(gateway, 200, $0) }) == 0 else { throw FixtureFailure.gateway }
        try LaneMessage(kind: .progress, body: Data("tunnel-reconnected".utf8)).write(to: 3)
    }
    try stop()
}

func selfTest() async throws {
    try LaneMessage.selfTest()
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-lane-gateway-\(UUID())")
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
        attributes: [.posixPermissions: NSNumber(value: 0o700)])
    defer { try? FileManager.default.removeItem(at: directory) }
    let base: [String: Any] = ["directory": directory.path, "clientCertificate": true]
    _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: base))
    for mode in [SyntheticCertificateMode.reconnect, .wrongPassphrase, .helperCrash] {
        var configuration = base
        configuration["certificateMode"] = mode.rawValue
        _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: configuration))
        configuration["clientCertificate"] = false
        do { _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: configuration)); throw FixtureFailure.protocolViolation }
        catch FixtureFailure.configuration {}
    }
    // Split includes: only the closed documentation prefixes, once each, without a fault mode.
    for includes in [["198.51.100.0/24"], ["198.51.100.0/24", "203.0.113.0/24"], ["2001:db8:1::/64"], ["203.0.113.0/26"],
                     ["203.0.113.32/27"], ["192.0.2.0/24"]] {
        var configuration = base
        configuration["splitIncludes"] = includes
        let setup = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: configuration))
        guard setup.splitIncludes?.map(\.rawValue) == includes else { throw FixtureFailure.protocolViolation }
    }
    // A second tunnel address, only beside split includes and from the closed set.
    var second = base
    second["splitIncludes"] = ["203.0.113.0/26"]
    second["tunnelAddress"] = "192.0.2.11"
    guard try GatewaySetup.decode(JSONSerialization.data(withJSONObject: second)).assignedAddress == .second,
          try GatewaySetup.decode(JSONSerialization.data(withJSONObject: base)).assignedAddress == .first else {
        throw FixtureFailure.protocolViolation
    }
    // A third one, whose gateway stays long.
    let third = base.merging(["splitIncludes": ["203.0.113.0/24"], "tunnelAddress": "192.0.2.12", "longHold": true]) { $1 }
    let long = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: third))
    guard long.assignedAddress == .third, long.longHold == true else { throw FixtureFailure.protocolViolation }
    // The re-point case's second profile: the upper /27 with the second address.
    var upper = base
    upper["splitIncludes"] = ["203.0.113.32/27"]
    upper["tunnelAddress"] = "192.0.2.11"
    guard try GatewaySetup.decode(JSONSerialization.data(withJSONObject: upper)).assignedAddress == .second,
          FixtureSplitInclude.thirdDocumentationUpper.header == "X-CSTP-Split-Include: 203.0.113.32/255.255.255.224\r\n" else {
        throw FixtureFailure.protocolViolation
    }
    // Slot A's scoped DNS: only `true`, only beside split includes.
    var pushed = base
    pushed["splitIncludes"] = ["192.0.2.0/24"]
    pushed["fixtureDNS"] = true
    guard try GatewaySetup.decode(JSONSerialization.data(withJSONObject: pushed)).fixtureDNS == true,
          GatewaySetup.fixtureDNSHeaders == "X-CSTP-DNS: 192.0.2.53\r\nX-CSTP-Split-DNS: a.fixture.test\r\n",
          FixtureSplitInclude.firstDocumentation.header == "X-CSTP-Split-Include: 192.0.2.0/255.255.255.0\r\n" else {
        throw FixtureFailure.protocolViolation
    }
    // In-tunnel answers: only `true`, only beside fixtureDNS.
    var answering = pushed
    answering["answerDNS"] = true
    guard try GatewaySetup.decode(JSONSerialization.data(withJSONObject: answering)).answerDNS == true else {
        throw FixtureFailure.protocolViolation
    }
    // A DNS server that stops answering: only `true`, only beside fixtureDNS, for one connection.
    for (extra, isValid) in [(["silencesDNS": true], true), (["silencesDNS": false], false), (["silencesDNS": true, "connections": 2], false),
                             (["silencesDNS": true, "answerDNS": true], false)] as [([String: Any], Bool)] {
        let decoded = try? GatewaySetup.decode(JSONSerialization.data(withJSONObject: pushed.merging(extra) { $1 }))
        guard (decoded != nil) == isValid, decoded == nil || decoded?.silencesDNS == true else { throw FixtureFailure.protocolViolation }
    }
    guard (try? GatewaySetup.decode(JSONSerialization.data(withJSONObject: base.merging(["silencesDNS": true]) { $1 }))) == nil else {
        throw FixtureFailure.protocolViolation
    }
    // Several connections: two to four, only beside fixtureDNS, never beside answers.
    for (extra, isValid) in [(["connections": 4], true), (["connections": 1], false), (["connections": 5], false),
                             (["connections": 2, "answerDNS": true], false)] as [([String: Any], Bool)] {
        guard ((try? GatewaySetup.decode(JSONSerialization.data(withJSONObject: pushed.merging(extra) { $1 }))) != nil) == isValid else {
            throw FixtureFailure.protocolViolation
        }
    }
    // A check's answer: only `true`, only beside its server's include, with no DNS pushed.
    for (extra, isValid) in [(["answersCheck": true, "splitIncludes": ["198.51.100.0/24"]], true),
                             (["answersCheck": false, "splitIncludes": ["198.51.100.0/24"]], false), (["answersCheck": true], false),
                             (["answersCheck": true, "splitIncludes": ["203.0.113.0/24"]], false),
                             (["answersCheck": true, "freezes": true, "splitIncludes": ["198.51.100.0/24"]], false),
                             (["answersCheck": true, "fixtureDNS": true, "splitIncludes": ["192.0.2.0/24", "198.51.100.0/24"]], false)]
        as [([String: Any], Bool)] {
        guard ((try? GatewaySetup.decode(JSONSerialization.data(withJSONObject: base.merging(extra) { $1 }))) != nil) == isValid else {
            throw FixtureFailure.protocolViolation
        }
    }
    // A website's servers: only valid ones, beside an include, alone.
    let servers = WebsiteCheckServers([.init(.page, at: "198.51.100.31", name: "page.example.test", issuer: "http://203.0.113.41/issuer"),
                                       .init(.pageWithoutIssuer, at: "198.51.100.33", name: "left.example.test"),
                                       .init(.silent, at: "198.51.100.32", name: "silent.example.test"),
                                       .init(.certificateOnly, at: "198.51.100.36", name: "control.example.test")])
    let website = try JSONSerialization.jsonObject(with: JSONEncoder().encode(servers))
    let unknownPlace = try JSONSerialization.jsonObject(with: JSONEncoder().encode(WebsiteCheckServers([
        .init(.page, at: "192.0.2.53", name: "page.example.test")])))
    for (extra, isValid) in [(["website": website, "splitIncludes": ["198.51.100.0/24"]], true), (["website": website], false),
                             (["website": unknownPlace, "splitIncludes": ["198.51.100.0/24"]], false),
                             (["website": website, "answersCheck": true, "splitIncludes": ["198.51.100.0/24"]], false),
                             (["website": website, "freezes": true, "splitIncludes": ["198.51.100.0/24"]], false),
                             (["website": website, "fixtureDNS": true, "splitIncludes": ["192.0.2.0/24"]], false)] as [([String: Any], Bool)] {
        guard ((try? GatewaySetup.decode(JSONSerialization.data(withJSONObject: base.merging(extra) { $1 }))) != nil) == isValid else {
            throw FixtureFailure.protocolViolation
        }
    }
    var told: [WebsiteCheckCertificates] = []
    _ = try makePages(servers, client: "192.0.2.10") { told.append($0) }
    // One issuer for all, a certificate of its own for each, and each fits into one message.
    guard told.map(\.address) == ["198.51.100.31", "198.51.100.33", "198.51.100.36"], Set(told.map(\.root)).count == 1,
          Set(told.map(\.server)).count == 3, told.allSatisfy({ !$0.root.isEmpty && !$0.issuer.isEmpty }),
          try told.allSatisfy({ try LaneMessage(kind: .setup, body: JSONEncoder().encode($0)).body.count > 0 }) else {
        throw FixtureFailure.protocolViolation
    }
    let seen = WebsiteCheckReport(LiveTunnelPages.Report(address: [198, 51, 100, 31], seen: .hello(name: "page.example.test"), taken: 7))
    guard seen == WebsiteCheckReport(address: "198.51.100.31", event: .hello, detail: "page.example.test", taken: 7) else { throw FixtureFailure.protocolViolation }
    try TunnelDrain.selfTest()
    var freezing = base
    freezing["splitIncludes"] = ["198.51.100.0/24"]
    freezing["freezes"] = true
    guard try GatewaySetup.decode(JSONSerialization.data(withJSONObject: freezing)).freezes == true else {
        throw FixtureFailure.protocolViolation
    }
    for refused in [["freezes": true], ["freezes": false, "splitIncludes": ["198.51.100.0/24"]],
                    ["freezes": true, "fixtureDNS": true, "splitIncludes": ["192.0.2.0/24"]],
                    ["fixtureDNS": true], ["fixtureDNS": false, "splitIncludes": ["192.0.2.0/24"]],
                    ["fixtureDNS": true, "splitIncludes": ["198.51.100.0/24"]],
                    ["answerDNS": true, "splitIncludes": ["192.0.2.0/24"]],
                    ["longHold": true, "splitIncludes": ["192.0.2.0/24"]],
                    ["longHold": false, "fixtureDNS": true, "splitIncludes": ["192.0.2.0/24"]],
                    ["answerDNS": false, "fixtureDNS": true, "splitIncludes": ["192.0.2.0/24"]]] as [[String: Any]] {
        let configuration = base.merging(refused) { $1 }
        do { _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: configuration)); throw FixtureFailure.protocolViolation }
        catch FixtureFailure.configuration {}
    }
    // A prefix outside the closed set is refused, including another /27.
    var unlisted = base
    unlisted["splitIncludes"] = ["203.0.113.64/27"]
    do { _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: unlisted)); throw FixtureFailure.protocolViolation }
    catch is DecodingError {}
    var unknownAddress = second
    unknownAddress["tunnelAddress"] = "192.0.2.13"
    do { _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: unknownAddress)); throw FixtureFailure.protocolViolation }
    catch is DecodingError {}
    for refused: [String: Any] in [["splitIncludes": []], ["splitIncludes": ["198.51.100.0/24", "198.51.100.0/24"]],
                                   ["splitIncludes": ["198.51.100.0/24"], "certificateMode": "reconnect"],
                                   ["tunnelAddress": "192.0.2.11"]] {
        var configuration = base
        configuration.merge(refused) { $1 }
        do { _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: configuration)); throw FixtureFailure.protocolViolation }
        catch FixtureFailure.configuration {}
    }
    for refused in [["203.0.113.0/25"], ["192.0.2.0/25"], ["2001:db8::/64"], ["2001:db8:1::/48"], ["198.51.100.0/255.255.255.0"]] {
        var configuration = base
        configuration["splitIncludes"] = refused
        do { _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: configuration)); throw FixtureFailure.protocolViolation }
        catch is DecodingError {}
    }
    guard FixtureSplitInclude.allCases.map(\.header) == ["X-CSTP-Split-Include: 192.0.2.0/255.255.255.0\r\n",
                                                          "X-CSTP-Split-Include: 198.51.100.0/255.255.255.0\r\n",
                                                          "X-CSTP-Split-Include: 203.0.113.0/255.255.255.0\r\n",
                                                          "X-CSTP-Split-Include: 2001:db8:1::/64\r\n",
                                                          "X-CSTP-Split-Include: 203.0.113.0/255.255.255.192\r\n",
                                                          "X-CSTP-Split-Include: 203.0.113.32/255.255.255.224\r\n"],
          FixtureSplitInclude.headers([.secondDocumentation, .thirdDocumentation])
            == "X-CSTP-Split-Include: 198.51.100.0/255.255.255.0\r\nX-CSTP-Split-Include: 203.0.113.0/255.255.255.0\r\n",
          FixtureSplitInclude.headers([.ipv6Documentation])
            == "X-CSTP-Address-IP6: 2001:db8::10/64\r\nX-CSTP-Split-Include: 2001:db8:1::/64\r\n" else {
        throw FixtureFailure.protocolViolation
    }
    var unknown = base
    unknown["certificateMode"] = "unknown"
    do { _ = try GatewaySetup.decode(JSONSerialization.data(withJSONObject: unknown)); throw FixtureFailure.protocolViolation }
    catch is DecodingError {}
    var error: Int32 = 0
    guard let gateway = fake_gateway_new_rsa(&error) else { throw FixtureFailure.gateway }
    defer { fake_gateway_free(gateway) }
    let encrypted = directory.appendingPathComponent("fixture.p12")
    guard encrypted.path.withCString({ path in
        "fixture-passphrase".withCString { fake_gateway_require_legacy_identity(gateway, path, $0) }
    }) == 0 else { throw FixtureFailure.gateway }
    let store = ProfileStore(paths: ProfileStorePaths(baseDirectory: directory.appendingPathComponent("app")))
    try await store.load()
    _ = try await store.importClientIdentity(from: encrypted,
        passphrase: SecretBytes(copying: Array("fixture-passphrase".utf8)))
    try firstRequestSelfTest()
    try signInSelfTest()
    try DesktopRouteProbe.selfTest()
    try LiveGatewayMain.selfTest()
}

guard geteuid() != 0, getuid() != 0 else { emit("fail", "desktop-required"); exit(77) }
let arguments = Array(CommandLine.arguments.dropFirst())
// Slots C and D, or slot E, with the arguments of --serve-live.
let otherSlots = ["--serve-live-questions": LiveSlotConfiguration.questionSlots, "--serve-live-certificate": [.slotE]]
if let slots = arguments.first.flatMap({ otherSlots[$0] }) {
    guard arguments.count == 2 || (arguments.count == 3 && arguments[2] == "--stop-on-eof") else {
        emit("fail", "invalid-role"); exit(64)
    }
    exit(LiveGatewayMain.serve(directoryPath: arguments[1], stopOnEndOfInput: arguments.count == 3,
                               slots: slots))
}
// --serve-live takes the state directory and, optionally and in this order,
// --stop-on-eof, --push-dns and --answer-dns (only after --push-dns); --setup-live takes --zeovpn PATH and the
// state directory; every other role takes no argument.
let liveOptions = Array(arguments.dropFirst(2))
let liveArguments = arguments.first == FixtureRole.serveLive.rawValue && arguments.count >= 2
    && [[], ["--stop-on-eof"], ["--push-dns"], ["--stop-on-eof", "--push-dns"], ["--push-dns", "--answer-dns"],
        ["--stop-on-eof", "--push-dns", "--answer-dns"]].contains(liveOptions)
let setupArguments = arguments.first == FixtureRole.setupLive.rawValue && arguments.count == 4
    && arguments[1] == "--zeovpn" && arguments[2].hasPrefix("/") && arguments[3].hasPrefix("/")
guard let first = arguments.first, let role = FixtureRole(rawValue: first),
      role == .serveLive ? liveArguments : role == .setupLive ? setupArguments : arguments.count == 1 else {
    emit("fail", "invalid-role"); exit(64)
}
if role == .serveLive {
    exit(LiveGatewayMain.serve(directoryPath: arguments[1], stopOnEndOfInput: liveOptions.contains("--stop-on-eof"),
                               pushDNS: liveOptions.contains("--push-dns"),
                               answerDNS: liveOptions.contains("--answer-dns")))
}
if role == .setupLive {
    guard let fixture = Bundle.main.executableURL?.resolvingSymlinksInPath().path else {
        emit("fail", "fixture-path"); exit(70)
    }
    let tools = LiveSetupProcessTools(zeovpnPath: arguments[2], fixturePath: fixture)
    exit(LiveSetup(tools: tools).run(stateDirectory: arguments[3]).rawValue)
}
do {
    switch role {
    case .selfTest:
        try await selfTest()
        emit("pass", "framing-and-real-identity-import")
    case .serve:
        try LaneMessage.configureSocket(3, timeoutSeconds: 120)
        let message = try LaneMessage.read(from: 3)
        guard message.kind == .setup else { throw FixtureFailure.protocolViolation }
        do { try serve(GatewaySetup.decode(message.body)) } catch {
            // The last word. The lane writes it into its record and stays red.
            let ending = error as? GatewayEnding ?? GatewayEnding(connection: 0, request: 0, step: .elsewhere)
            try? LaneMessage(kind: .progress, body: Data(ending.text.utf8)).write(to: 3)
            throw error
        }
    case .serveLive, .setupLive:
        break
    case .routeProbe:
        try LaneMessage.configureSocket(3, timeoutSeconds: 15)
        let message = try LaneMessage.read(from: 3, deadline: .now.advanced(by: .seconds(15)))
        guard message.kind == .setup else { throw FixtureFailure.protocolViolation }
        let result = try DesktopRouteProbe.run(message.body)
        try LaneMessage(kind: .progress, body: JSONEncoder().encode(result)).write(to: 3)
        guard shutdown(3, SHUT_WR) == 0 else { throw FixtureFailure.protocolViolation }
    }
} catch {
    // Never emit arbitrary gateway, configuration, path or framework errors.
    emit("fail", "fixture-refused"); exit(70)
}
#else
print("{\"caseID\":\"desktop-gateway\",\"reason\":\"debug-build-required\",\"status\":\"fail\"}")
exit(77)
#endif
