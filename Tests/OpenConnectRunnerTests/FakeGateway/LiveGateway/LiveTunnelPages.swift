import OpenConnectRunnerTestSupport

/// The issuer of a run's pages, in memory only.
public final class LivePageIssuer {
    public struct Failure: Error, Equatable { public let code: Int32 }
    fileprivate let issuer: OpaquePointer

    public init() throws {
        var error: Int32 = 0
        guard let issuer = page_issuer_new(&error) else { throw Failure(code: error) }
        self.issuer = issuer
    }

    deinit { page_issuer_free(issuer) }
}

/// What a page is known by: its certificate and the addresses written into it.
public final class LivePage {
    public enum Certificate { case root, issuer, server }

    /// Where a program could fetch what it misses. Nil is not written.
    public struct Addresses: Sendable {
        public var issuer: String?, state: String?, list: String?
        public init(issuer: String? = nil, state: String? = nil, list: String? = nil) { (self.issuer, self.state, self.list) = (issuer, state, list) }
    }

    fileprivate let identity: OpaquePointer

    public init(_ name: String, from issuer: LivePageIssuer, addresses: Addresses = Addresses(), leavesIssuerOut: Bool = false) throws {
        var error: Int32 = 0
        guard let identity = page_identity_new(
            issuer.issuer, name, addresses.issuer, addresses.state, addresses.list, leavesIssuerOut ? 1 : 0, &error
        ) else { throw LivePageIssuer.Failure(code: error) }
        self.identity = identity
    }

    deinit { page_identity_free(identity) }

    public func copy(_ certificate: Certificate) throws -> [UInt8] {
        let which = switch certificate {
        case .root: PAGE_CERTIFICATE_ROOT
        case .issuer: PAGE_CERTIFICATE_ISSUER
        case .server: PAGE_CERTIFICATE_SERVER
        }
        var bytes = [UInt8](repeating: 0, count: 4_096)
        let count = page_identity_copy(identity, which, &bytes, bytes.count)
        guard count > 0 else { throw LivePageIssuer.Failure(code: count) }
        return Array(bytes.prefix(Int(count)))
    }
}

/// The servers inside a slot's tunnel, one for each address, all on one port.
/// Packets go in; packets and what was seen come out at once, so whoever reads
/// the tunnel never waits for a server. Used by one thread.
public final class LiveTunnelPages {
    public enum Server {
        case page(LivePage)
        /// Takes connections and bytes, and says nothing.
        case silent
    }

    public enum Seen: Equatable, Sendable {
        case opened
        /// The client's first bytes came.
        case began
        /// TLS began, for this name; "" when it named none.
        case hello(name: String)
        /// The client has confirmed every byte of the certificate.
        case certificateArrived
        /// So many bytes came from the client since the certificate, and it has
        /// not accepted it yet.
        case afterCertificate(bytes: Int)
        case certificateAccepted
        /// The first whole request, answered.
        case request(host: String)
        /// So many bytes came inside TLS after that one: it was not the only one.
        case afterRequest(bytes: Int)
        /// More of its bytes came, and nothing else is to be said about them.
        case more
        case repeated, clientFinished, reset, closed
        /// The packets did not follow on, or TLS failed. Said once.
        case failed(LiveTCPEnd.Failure)
        case refused(code: Int32)
    }

    public struct Report: Equatable, Sendable {
        public let address: [UInt8]
        public let seen: Seen
        /// The client's bytes that this connection had taken by then.
        public let taken: Int

        public init(address: [UInt8], seen: Seen, taken: Int = 0) { (self.address, self.seen, self.taken) = (address, seen, taken) }
    }

    public struct Answer: Equatable, Sendable {
        public var packets: [[UInt8]] = []
        /// True once the packets are sent.
        public var reports: [Report] = []

        public init(packets: [[UInt8]] = [], reports: [Report] = []) { (self.packets, self.reports) = (packets, reports) }
    }

    private struct Place {
        let server: Server
        var end: LiveTCPEnd
        var talk: Talk?
        var hasBegun = false, hasFailed = false, isSilentNow = false
        var taken = 0
    }

    /// One connection's TLS.
    private final class Talk {
        let connection: OpaquePointer
        /// Kept as long as the connection that uses it.
        private let page: LivePage
        var told = PAGE_STAGE_NEW
        /// The server's bytes up to the end of the certificate, until they arrived.
        var certificateEnd: Int?
        var (after, afterRequest) = (0, 0)

        init(_ page: LivePage) throws {
            var error: Int32 = 0
            guard let connection = page_connection_new(page.identity, &error) else { throw LivePageIssuer.Failure(code: error) }
            (self.connection, self.page) = (connection, page)
        }

        deinit { page_connection_free(connection) }

        var stage: page_stage { page_connection_stage(connection) }

        func take(_ bytes: [UInt8]) -> Int32 { page_connection_take(connection, bytes, bytes.count) }

        func give() -> [UInt8] {
            var all: [UInt8] = [], block = [UInt8](repeating: 0, count: 16_384)
            while true {
                let count = page_connection_give(connection, &block, block.count)
                guard count > 0 else { return all }
                all += block.prefix(Int(count))
            }
        }
    }

    private let client: [UInt8], port: UInt16
    private var places: [[UInt8]: Place] = [:]

    public init(client: [UInt8], port: UInt16 = 443, servers: [[UInt8]: Server]) {
        (self.client, self.port) = (client, port)
        for (address, server) in servers { places[address] = Self.place(server, client, address, port) }
    }

    private static func place(_ server: Server, _ client: [UInt8], _ address: [UInt8], _ port: UInt16) -> Place {
        Place(server: server, end: LiveTCPEnd(client: client, server: address, port: port, first: .random(in: .min ... .max)))
    }

    /// Nil when the packet is for none of the servers.
    public func receive(_ packet: [UInt8]) -> Answer? {
        guard packet.count >= 40, packet[0] == 0x45, packet[9] == 6 else { return nil }
        let address = Array(packet[16..<20])
        guard var place = places.removeValue(forKey: address) else { return nil }
        // A new connection after the last one is over. One beside it is a failure.
        if place.end.isOver, packet[33] & 0x12 == 0x02 { place = Self.place(place.server, client, address, port) }
        defer { places[address] = place }
        var answer = Answer()
        func report(_ seen: Seen) { answer.reports.append(Report(address: address, seen: seen, taken: place.taken)) }
        func note(_ outcome: LiveTCPEnd.Outcome) -> [LiveTCPEnd.Event] {
            switch outcome {
            case .ignored: break
            case .failed(let failure):
                if !place.hasFailed { report(.failed(failure)) }
                place.hasFailed = true
            case .step(let step):
                answer.packets += step.packets
                return step.events
            }
            return []
        }
        let events = note(place.end.receive(packet))
        // First: the same packet can bring the client's answer to the certificate.
        if let talk = place.talk, let end = talk.certificateEnd, place.end.confirmedBytes >= end {
            talk.certificateEnd = nil
            report(.certificateArrived)
        }
        for event in events {
            switch event {
            case .opened:
                report(.opened)
                guard case .page(let page) = place.server else { break }
                do { place.talk = try Talk(page) } catch {
                    report(.refused(code: (error as? LivePageIssuer.Failure)?.code ?? -1))
                    place.isSilentNow = true
                }
            case .bytes(let bytes):
                place.taken += bytes.count
                let before = answer.reports.count
                defer { if answer.reports.count == before { report(.more) } }
                if !place.hasBegun { report(.began) }
                place.hasBegun = true
                guard let talk = place.talk, !place.isSilentNow else { break }
                let result = talk.take(bytes)
                let reply = talk.give(), given = place.end.givenBytes
                // After its end the server sends nothing more.
                if !reply.isEmpty, talk.told != PAGE_STAGE_ANSWERED { _ = note(place.end.send(reply)) }
                if talk.told.rawValue < PAGE_STAGE_CERTIFICATE.rawValue, talk.stage.rawValue >= PAGE_STAGE_CERTIFICATE.rawValue,
                   place.end.givenBytes > given {
                    talk.certificateEnd = place.end.givenBytes
                }
                tell(talk, report)
                if result < 0 {
                    report(.refused(code: result))
                    place.isSilentNow = true
                }
                if result < 0 || talk.stage == PAGE_STAGE_ANSWERED { _ = note(place.end.finish()) }
            case .repeated: report(.repeated)
            case .clientFinished:
                report(.clientFinished)
                _ = note(place.end.finish())
            case .reset: report(.reset)
            case .closed: report(.closed)
            }
        }
        return answer
    }

    /// What TLS reached since the last time.
    private func tell(_ talk: Talk, _ report: (Seen) -> Void) {
        let stage = talk.stage
        if talk.told.rawValue < PAGE_STAGE_HELLO.rawValue, stage.rawValue >= PAGE_STAGE_HELLO.rawValue {
            report(.hello(name: String(cString: page_connection_name(talk.connection))))
        }
        if talk.told.rawValue < PAGE_STAGE_SECURED.rawValue, stage.rawValue >= PAGE_STAGE_SECURED.rawValue { report(.certificateAccepted) }
        if talk.told.rawValue < PAGE_STAGE_ANSWERED.rawValue, stage.rawValue >= PAGE_STAGE_ANSWERED.rawValue {
            report(.request(host: String(cString: page_connection_host(talk.connection))))
        }
        talk.told = stage
        let after = page_connection_bytes_after_certificate(talk.connection)
        if stage == PAGE_STAGE_CERTIFICATE, after > talk.after {
            talk.after = after
            report(.afterCertificate(bytes: after))
        }
        let more = page_connection_bytes_after_request(talk.connection)
        if more > talk.afterRequest {
            talk.afterRequest = more
            report(.afterRequest(bytes: more))
        }
    }
}
