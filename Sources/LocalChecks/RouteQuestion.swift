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

    /// Only IPv4: nothing else gets a socket through a tunnel. Answers within a
    /// second, however busy this Mac is with its routes, or as soon as the queue
    /// comes to it.
    static func ask(_ address: IPAddressLiteral) async -> SystemRoute {
        guard address.family == .ipv4 else { return .unknown }
        let deadline = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + patience
        // The wait below is not for a task's own thread. Every question has a
        // socket of its own, so none waits for another.
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async { continuation.resume(returning: answer(for: address, until: deadline)) }
        }
    }

    private static func answer(for address: IPAddressLiteral, until deadline: UInt64) -> SystemRoute {
        func isOver() -> Bool { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) >= deadline }
        // The queue may have come to it too late.
        guard !isOver() else { return .unknown }
        let descriptor = socket(PF_ROUTE, SOCK_RAW, AF_INET)
        guard descriptor >= 0 else { return .unknown }
        defer { close(descriptor) }
        guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0, fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0 else { return .unknown }
        let sequence = Int32.random(in: 1 ... .max), message = question(for: address, sequence: sequence)
        guard !isOver() else { return .unknown }
        guard write(descriptor, message, message.count) == message.count else {
            // The system says here too that there is no route.
            let hasNoRoute = errno == ESRCH
            return hasNoRoute && !isOver() ? .none : .unknown
        }
        var buffer = [UInt8](repeating: 0, count: 2048)
        // Every such socket hears of every change of a route as well.
        while true {
            let now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
            guard now < deadline else { return .unknown }
            var ready = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
            // Rounded up, so the last millisecond is not a busy loop.
            let polled = poll(&ready, 1, Int32((deadline - now) / 1_000_000) + 1)
            if polled < 0, errno == EINTR { continue }
            guard polled > 0 else { return .unknown }
            let count = read(descriptor, &buffer, buffer.count)
            if count < 0, errno == EINTR || errno == EAGAIN { continue }
            guard count > 0 else { return .unknown }
            if let found = route(in: Array(buffer.prefix(count)), process: getpid(), sequence: sequence) { return isOver() ? .unknown : found }
        }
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
            // Not one that was cut off.
            guard Int(bytes.loadUnaligned(as: UInt16.self)) == message.count else { return nil }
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
