import VPNCore

/// Which server and address comes next: the first address of each server, then
/// the second of each, and so on. So a name with many dead addresses does not
/// use up the time for the other servers. A name is looked up once, when its
/// first turn comes.
struct ServerTurns {
    typealias Server = OpenVPNSettings.Server

    enum Step: Equatable {
        case lookUp(String)
        case connect(Server, IPAddressLiteral)
    }

    private let servers: [Server]
    private var addresses: [String: [IPAddressLiteral]] = [:]
    private var turn = 0

    init(_ servers: [Server]) { self.servers = servers }

    var hasSeveralServers: Bool { servers.count > 1 }

    /// Nil when nothing is left.
    mutating func next() -> Step? {
        guard !servers.isEmpty else { return nil }
        while true {
            let (round, index) = turn.quotientAndRemainder(dividingBy: servers.count)
            // All names are known after the first round.
            if index == 0, round > 0, !addresses.values.contains(where: { $0.count > round }) { return nil }
            let server = servers[index]
            guard let found = addresses[server.endpoint.host] else { return .lookUp(server.endpoint.host) }
            turn += 1
            if round < found.count { return .connect(server, found[round]) }
        }
    }

    /// Something is left, or may be once its name is known.
    var mayHaveMore: Bool {
        var later = self
        return later.next() != nil
    }

    mutating func found(_ addresses: [IPAddressLiteral], for host: String) { self.addresses[host] = addresses }
}
