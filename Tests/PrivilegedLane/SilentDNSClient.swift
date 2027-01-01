#if DEBUG
import Darwin
import Foundation
import LocalChecks
import PrivilegedLaneProtocol
import VPNCore

// PRD #4's case for a silent DNS server, the part that runs as the desktop
// user: the app's own question and its own judgement of the answers, with
// shorter limits, and a datagram to another service in the same tunnel.

enum SilentDNSOrder: Codable, Equatable {
    /// The tunnel is `interface`. The judgement begins anew.
    case begin(interface: String)
    /// One datagram to the echo service, then the app's question to the server.
    case round
    /// A question for `label`, sent without a tunnel to an address that none
    /// has: the proof that the capture sees such a name.
    case control(label: String)
}

/// What one round showed.
struct SilentDNSRound: Codable, Equatable {
    enum Answer: String, Codable { case answered, silent, notAsked }
    enum Step: String, Codable { case none, reconnect, end }
    var answer = Answer.notAsked
    /// What the app would show and do after this round.
    var isDegraded = false
    var step = Step.none
    /// The other service in the tunnel gave the datagram back.
    var hasEcho = false
    /// Since the last answer, at the moment of the app's judgement.
    var silentMilliseconds = 0
}

actor SilentDNSClient {
    /// Seconds where the app waits for minutes, in the same proportion.
    static let degraded = Duration.seconds(8), frozen = Duration.seconds(16)
    static let controlAddress = "198.51.100.53"

    private var probe: TunnelProbe?
    private var health = TunnelHealth()
    private var lastAnswer = ContinuousClock.now

    func follow(_ order: SilentDNSOrder) async throws -> SilentDNSRound {
        switch order {
        case .begin(let interface):
            guard let path = TunnelPath(interfaceName: interface), let server = IPAddressLiteral(rawValue: RootDNSFixture.server),
                  let domain = DNSDomain(rawValue: RootDNSFixture.domain) else { throw LaneMessageError.malformedHeader }
            probe = TunnelProbe(path: path, servers: [server], domain: domain)
            var limits = TunnelHealth.Limits()
            (limits.degraded, limits.frozen) = (Self.degraded, Self.frozen)
            health = TunnelHealth(limits: limits)
            return SilentDNSRound()
        case .round: return try await round()
        case .control(let label):
            var question: [UInt8] = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
            for part in [label, "test"] { question.append(UInt8(part.utf8.count)); question += Array(part.utf8) }
            question += [0, 0, 1, 0, 1] as [UInt8]
            return SilentDNSRound(hasEcho: try Self.exchange(question, with: Self.controlAddress, port: 53, seconds: 0) != nil)
        }
    }

    private func round() async throws -> SilentDNSRound {
        guard let probe else { throw LaneMessageError.malformedHeader }
        var round = SilentDNSRound()
        // Not bound to the tunnel: the system's own routes lead there.
        let sent = (0..<16).map { _ in UInt8.random(in: .min ... .max) }
        round.hasEcho = try Self.exchange(sent, with: SilentDNSEcho.address, port: SilentDNSEcho.port, seconds: 2) == sent
        health.willAsk(1)
        switch await probe.ask() {
        case .answered: round.answer = .answered
        case .silent: round.answer = .silent
        case .notAsked: return round
        }
        let packets = probe.packets(), now = ContinuousClock.now
        if round.answer == .answered { lastAnswer = now }
        let (seconds, rest) = (now - lastAnswer).components
        round.silentMilliseconds = Int(seconds) * 1_000 + Int(rest / 1_000_000_000_000_000)
        switch health.round(at: now, answered: round.answer == .answered, received: packets?.received, sent: packets?.sent) {
        case .none: round.step = .none
        case .reconnect: round.step = .reconnect
        case .end: round.step = .end
        }
        round.isDegraded = health.isDegraded
        return round
    }

    /// Nil when it was not sent or nothing came back. Without `seconds` nothing
    /// is waited for, and a sent datagram gives an empty answer.
    private static func exchange(_ bytes: [UInt8], with text: String, port: UInt16, seconds: Int) throws -> [UInt8]? {
        let descriptor = socket(AF_INET, SOCK_DGRAM, 0)
        guard descriptor >= 0, fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0 else { throw LaneMessageError.ioFailure }
        defer { Darwin.close(descriptor) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        guard inet_pton(AF_INET, text, &address.sin_addr) == 1 else { throw LaneMessageError.malformedHeader }
        let isConnected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) == 0 }
        }
        guard isConnected, send(descriptor, bytes, bytes.count, 0) == bytes.count else { return nil }
        guard seconds > 0 else { return [] }
        var ready = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        guard poll(&ready, 1, Int32(seconds * 1_000)) == 1 else { return nil }
        var buffer = [UInt8](repeating: 0, count: SilentDNSEcho.maximumBytes)
        let count = recv(descriptor, &buffer, buffer.count, 0)
        return count >= 0 ? Array(buffer.prefix(count)) : nil
    }
}
#endif
