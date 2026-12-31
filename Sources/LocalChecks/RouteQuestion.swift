import Darwin
import Dispatch
import VPNCore

/// Where the system would send ordinary traffic for an address now.
enum SystemRoute: Equatable, Sendable {
    /// The system's number for the interface.
    case interface(UInt32)
    /// It would send it nowhere.
    case none
    /// It did not say.
    case unknown
}

/// Asks the system's routing table for one address, as any program may. It
/// sends no packet and changes no route.
enum RouteQuestion {
    /// The parts of `struct rt_msghdr` (`net/route.h`) that are used here.
    /// Swift does not offer the type.
    enum Header {
        static let size = 92
        static let version = 2, type = 3, index = 4, flags = 8, addresses = 12, process = 16, sequence = 20, error = 24
    }

    private static let version: UInt8 = 5
    /// `RTM_GET` and `RTA_DST`.
    private static let get: UInt8 = 4
    private static let destination: Int32 = 1
    /// `RTF_REJECT` and `RTF_BLACKHOLE`: the route is there to drop packets.
    static let dropping: Int32 = 0x8 | 0x1000
    /// The answer comes at once. This only ends a wait for one that is lost.
    private static let patience: UInt64 = 1_000_000_000

    private static let queue = DispatchQueue(label: "zeo.checks.route")

    /// Only IPv4: nothing else gets a socket through a tunnel.
    static func ask(_ address: IPAddressLiteral) async -> SystemRoute {
        guard address.family == .ipv4 else { return .unknown }
        // The read can wait, so it is not for a task's own thread.
        return await withCheckedContinuation { continuation in
            queue.async { continuation.resume(returning: answer(for: address)) }
        }
    }

    private static func answer(for address: IPAddressLiteral) -> SystemRoute {
        let descriptor = socket(PF_ROUTE, SOCK_RAW, AF_INET)
        guard descriptor >= 0 else { return .unknown }
        defer { close(descriptor) }
        var limit = timeval(tv_sec: 1, tv_usec: 0)
        guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0,
              setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &limit, socklen_t(MemoryLayout<timeval>.size)) == 0 else { return .unknown }
        let sequence = Int32.random(in: 1 ... .max), message = question(for: address, sequence: sequence)
        guard write(descriptor, message, message.count) == message.count else {
            // The system says here too that there is no route.
            return errno == ESRCH ? .none : .unknown
        }
        var buffer = [UInt8](repeating: 0, count: 2048)
        let start = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        // Every such socket hears of every change of a route as well.
        while clock_gettime_nsec_np(CLOCK_UPTIME_RAW) - start < patience {
            let count = read(descriptor, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return .unknown }
            if let found = route(in: Array(buffer.prefix(count)), process: getpid(), sequence: sequence) { return found }
        }
        return .unknown
    }

    static func question(for address: IPAddressLiteral, sequence: Int32) -> [UInt8] {
        var message = [UInt8](repeating: 0, count: Header.size)
        var target = sockaddr_in()
        target.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        target.sin_family = sa_family_t(AF_INET)
        withUnsafeMutableBytes(of: &target.sin_addr) { $0.copyBytes(from: address.bytes) }
        withUnsafeBytes(of: target) { message.append(contentsOf: $0) }
        let length = UInt16(message.count)
        message.withUnsafeMutableBytes { bytes in
            bytes.storeBytes(of: length, as: UInt16.self)
            bytes[Header.version] = version
            bytes[Header.type] = get
            bytes.storeBytes(of: destination, toByteOffset: Header.addresses, as: Int32.self)
            bytes.storeBytes(of: sequence, toByteOffset: Header.sequence, as: Int32.self)
        }
        return message
    }

    /// Nil for a message that does not answer this question.
    static func route(in message: [UInt8], process: Int32, sequence: Int32) -> SystemRoute? {
        guard message.count >= Header.size, message[Header.version] == version, message[Header.type] == get else { return nil }
        return message.withUnsafeBytes { bytes in
            func number(_ offset: Int) -> Int32 { bytes.loadUnaligned(fromByteOffset: offset, as: Int32.self) }
            guard number(Header.process) == process, number(Header.sequence) == sequence else { return nil }
            switch number(Header.error) {
            case 0: break
            case ESRCH: return SystemRoute.none
            default: return .unknown
            }
            guard number(Header.flags) & dropping == 0 else { return SystemRoute.none }
            let index = bytes.loadUnaligned(fromByteOffset: Header.index, as: UInt16.self)
            return index == 0 ? .unknown : .interface(UInt32(index))
        }
    }
}
