import Darwin
import Dispatch
import VPNCore

/// Asks one connection's DNS servers, through its tunnel only, whether they are
/// there, and reads what the tunnel received (PRD #4, M6). ``TunnelHealth``
/// says what follows from it.
public struct TunnelProbe: Sendable {
    /// What one round of questions showed.
    public enum Answer: Equatable, Sendable {
        /// A server answered.
        case answered
        /// Every server was asked and had its time, and none answered.
        case silent
        /// Not every question could be sent, too much else came in, or the
        /// round was cancelled. It says nothing about the servers.
        case notAsked
    }

    /// How long each server has to answer, from its question on.
    public static let patience = Duration.seconds(5)

    private let path: TunnelPath
    private let servers: [IPAddressLiteral]
    private let labels: [[UInt8]]
    var port: UInt16 = 53
    /// Tests replace it, to delay or refuse a question.
    var whileCurrent: @Sendable (_ use: () -> Void) -> Bool = { use in
        use()
        return true
    }

    /// Nil without a server that can be asked: only IPv4 is known to stay
    /// inside the tunnel.
    public init?(path: TunnelPath, servers: [IPAddressLiteral], domain: DNSDomain) {
        let usable = servers.filter { $0.family == .ipv4 }
        guard !usable.isEmpty else { return nil }
        self.path = path
        self.servers = usable
        labels = domain.rawValue.split(separator: ".").map { Array($0.utf8) }
    }

    /// Asks every server once. It returns at the first answer, and when the
    /// task is cancelled; every socket is closed by then.
    public func ask(within patience: Duration = Self.patience) async -> Answer {
        await withTaskGroup(of: Answer.self) { group in
            let path = path
            let tunnel = TunnelBinding(path: path, whileCurrent: whileCurrent)
            for server in servers {
                let (labels, port) = (labels, port)
                group.addTask {
                    await SocketOperation.run(interrupted: { .notAsked }) {
                        LivenessQuery(operation: $0, labels: labels, server: SocketAddress(server, port: port), tunnel: tunnel, patience: patience)
                    }
                }
            }
            // Silent only when each one says so itself.
            var isEveryoneAsked = true
            for await answer in group {
                if answer == .answered {
                    group.cancelAll()
                    return .answered
                }
                if answer == .notAsked { isEveryoneAsked = false }
            }
            return isEveryoneAsked && !Task.isCancelled ? .silent : .notAsked
        }
    }

    /// Whether the interface is still the one that was asked through.
    public var isPresent: Bool { path.isPresent }

    /// The tunnel's packets since it was made. Nil when the interface is gone
    /// or the system does not tell.
    public func packets() -> TunnelPackets? {
        guard path.isPresent else { return nil }
        return InterfaceCounter.packets(interfaceIndex: path.interfaceIndex)
    }
}

public struct TunnelPackets: Equatable, Sendable {
    public let received: UInt64
    /// With those the system could not hand to the VPN's program. Packets that
    /// still wait because the program does not read are in neither count.
    public let sent: UInt64
}

/// One question to one server. Any answer means that the server is there, also
/// a refusal or an error, so nothing but the header is looked at.
final class LivenessQuery: SocketWork {
    private static let startOfAuthority: UInt16 = 6
    static let headerBytes = 12

    private unowned let operation: SocketOperation<TunnelProbe.Answer>
    private let labels: [[UInt8]]
    private let server: SocketAddress
    private let tunnel: TunnelBinding
    private let patience: Duration
    /// From the system's secure generator.
    private let id = UInt16.random(in: .min ... .max)
    private var ignored = 0

    var interrupted: TunnelProbe.Answer? { .notAsked }

    init(operation: SocketOperation<TunnelProbe.Answer>, labels: [[UInt8]], server: SocketAddress, tunnel: TunnelBinding,
         patience: Duration) {
        self.operation = operation
        self.labels = labels
        self.server = server
        self.tunnel = tunnel
        self.patience = patience
    }

    func start() {
        let query = DNSQuestion.encoded(labels, type: Self.startOfAuthority, id: id)
        var isSent = false
        let isOpen = operation.begin(server, type: SOCK_DGRAM, tunnel: tunnel) {
            isSent = server.connect($0) == 0 && send($0, query, query.count, 0) == query.count
        }
        guard isOpen, isSent else { return operation.end(.notAsked) }
        // This clock stands still while the Mac sleeps.
        let (seconds, attoseconds) = patience.components
        let time = DispatchTimeInterval.milliseconds(Int(seconds) * 1_000 + Int(attoseconds / 1_000_000_000_000_000))
        operation.queue.asyncAfter(deadline: .now() + time) { [weak operation] in operation?.end(.silent) }
        operation.watch(DispatchSource.makeReadSource(fileDescriptor: operation.descriptor, queue: operation.queue)) { [unowned self] in receive() }
    }

    /// One datagram per event, so a cancellation gets its turn.
    private func receive() {
        // One byte more than allowed, so a longer datagram shows.
        var buffer = [UInt8](repeating: 0, count: DNSReply.maximumBytes + 1)
        let count = recv(operation.descriptor, &buffer, buffer.count, 0)
        guard count >= 0 else {
            switch errno {
            // A refusal is no answer, and it does not shorten the time: the
            // server can be starting. It is told once and then gone.
            case EAGAIN, EINTR, ECONNREFUSED: break
            default: operation.end(.notAsked)
            }
            return
        }
        if Self.isAnswer(buffer.prefix(count), id: id) { return operation.end(.answered) }
        ignored += 1
        // The time is not over, so this is no silence.
        if ignored >= ResolverQuery.maximumDatagrams { operation.end(.notAsked) }
    }

    static func isAnswer(_ datagram: ArraySlice<UInt8>, id: UInt16) -> Bool {
        let bytes = Array(datagram.prefix(3))
        return (headerBytes...DNSReply.maximumBytes).contains(datagram.count)
            && bytes[0] == UInt8(id >> 8) && bytes[1] == UInt8(id & 0xFF) && bytes[2] & 0x80 != 0
    }
}

enum InterfaceCounter {
    /// The system's 64-bit counts of an interface. For a tunnel, received are
    /// the packets the VPN's program handed over.
    static func packets(interfaceIndex: UInt32) -> TunnelPackets? {
        var name: [Int32] = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, Int32(bitPattern: interfaceIndex)]
        var size = 0
        guard interfaceIndex != 0, sysctl(&name, UInt32(name.count), nil, &size, nil, 0) == 0 else { return nil }
        // Addresses can be added between the two calls.
        size += 1_024
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&name, UInt32(name.count), &buffer, &size, nil, 0) == 0 else { return nil }
        return buffer.withUnsafeBytes { raw in
            guard size >= MemoryLayout<if_msghdr2>.size, size <= raw.count else { return nil }
            // The interface's own record is the first one.
            let record = raw.loadUnaligned(as: if_msghdr2.self)
            guard Int32(record.ifm_type) == RTM_IFINFO2, UInt32(record.ifm_index) == interfaceIndex else { return nil }
            return TunnelPackets(received: record.ifm_data.ifi_ipackets, sent: record.ifm_data.ifi_opackets &+ record.ifm_data.ifi_oerrors)
        }
    }
}
