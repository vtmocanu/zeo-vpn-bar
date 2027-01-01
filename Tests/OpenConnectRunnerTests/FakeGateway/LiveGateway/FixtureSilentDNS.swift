import Foundation
import PrivilegedLaneProtocol

/// PRD #4's case for a DNS server that stops answering and answers again: the
/// inside of the stand-in gateway's tunnel. It answers the app's question for
/// the domain and the lane's names until ``isSilent`` is set, and then only
/// counts them. The echo service and the keep-alive answers go on: only the DNS
/// server is silent, not the VPN. No socket and no clock: the caller has both.
public final class FixtureSilentDNS {
    public private(set) var told = SilentDNSTold()
    public var isSilent: Bool { get { told.isSilent } set { told.isSilent = newValue } }

    private let client: [UInt8]
    private let server: [UInt8]
    private let echo: [UInt8]
    private let dns: LiveSlotDNS

    public init?(client: String, dns: LiveSlotDNS) {
        guard let client = LiveDNSResponder.address(client), let server = LiveDNSResponder.address(dns.server),
              let echo = LiveDNSResponder.address(SilentDNSEcho.address) else { return nil }
        (self.client, self.server, self.echo, self.dns) = (client, server, echo, dns)
    }

    /// The packet that goes back for this one, if any.
    public func reply(to packet: [UInt8]) -> [UInt8]? {
        if let back = LiveDNSResponder.datagram(packet, from: client, to: echo, port: SilentDNSEcho.port) {
            guard back.payload.count <= SilentDNSEcho.maximumBytes else { return nil }
            told.echoed += 1
            return LiveDNSResponder.ipv4UDP(back.payload, source: echo, destination: client, sourcePort: SilentDNSEcho.port,
                                            destinationPort: back.sourcePort)
        }
        if let asked = LiveDNSResponder.datagram(packet, from: client, to: server, port: 53),
           let question = try? NetworkSpikeDNS.question(Data(asked.payload)) {
            if question.type == 6, question.labels.joined(separator: ".") == dns.domain {
                guard !isSilent else {
                    told.presenceUnanswered += 1
                    return nil
                }
                told.presenceAnswered += 1
                return LiveDNSResponder.ipv4UDP(LiveDNSResponder.startOfAuthorityReply(question, domain: dns.domain), source: server,
                                                destination: client, sourcePort: 53, destinationPort: asked.sourcePort)
            }
            // Any kind of question for such a name has arrived unanswered.
            if isSilent, question.labels.dropFirst().joined(separator: ".") == dns.domain, let label = question.labels.first,
               LiveDNSResponder.isNonce(label) { Self.note(label, in: &told.namesUnanswered) }
        }
        guard !isSilent else { return nil }
        switch LiveDNSResponder.answer(packet, client: client, dns: dns) {
        case .answered(let reply, let nonce):
            Self.note(nonce, in: &told.namesAnswered)
            return reply
        case .empty(let reply): return reply
        case .ignored: return nil
        }
    }

    private static func note(_ label: String, in names: inout [String]) {
        if names.count < SilentDNSTold.maximumNames, !names.contains(label) { names.append(label) }
    }

    /// Reads the tunnel's frames until it ends. `receive` waits for at most
    /// `count` bytes, and deals with the lane's words itself: it never gives up
    /// a part of a frame that has come. `send` sends a whole frame.
    public func run(receive: (_ count: Int) -> FixtureTunnelDNS.Received, send: ([UInt8]) -> Bool) -> FixtureTunnelDNS.End {
        func read(_ count: Int, isInside: Bool) -> Result<[UInt8], FixtureTunnelDNS.End> {
            var bytes: [UInt8] = []
            while bytes.count < count {
                switch receive(count - bytes.count) {
                case .bytes(let chunk):
                    guard !chunk.isEmpty, chunk.count <= count - bytes.count else { return .failure(.receiveFailed) }
                    bytes += chunk
                case .stopped: return .failure(.stopped)
                case .closed: return .failure(bytes.isEmpty && !isInside ? .closed : .invalidFrame)
                case .timedOut: return .failure(.idle)
                case .failed: return .failure(.receiveFailed)
                }
            }
            return .success(bytes)
        }
        while true {
            let header: [UInt8], payload: [UInt8]
            switch read(LiveCSTPHeader.size, isInside: false) {
            case .success(let bytes): header = bytes
            case .failure(let end): return end
            }
            // Other programs can use the tunnel too, up to its MTU.
            guard let frame = LiveCSTPHeader.parse(header, maximumLength: 1_500) else { return .invalidFrame }
            switch read(frame.length, isInside: true) {
            case .success(let bytes): payload = bytes
            case .failure(let end): return end
            }
            switch frame.kind {
            case .dpdRequest: guard send(LiveCSTPHeader.encode(.dpdResponse)) else { return .sendFailed }
            case .disconnect: return .disconnected
            case .data:
                if let reply = reply(to: payload) {
                    guard send(LiveCSTPHeader.encode(.data, length: reply.count) + reply) else { return .sendFailed }
                }
            case .compressed, .dpdResponse, .keepalive: break
            }
        }
    }
}
