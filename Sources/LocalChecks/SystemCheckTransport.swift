import Darwin
import Dispatch
import class Foundation.NSLock
import VPNCore

/// The real network, without privileges: plain sockets and the system's
/// asynchronous resolver interface.
struct SystemCheckTransport: CheckTransport {
    /// 53, except for a test's own responder.
    var resolverPort: UInt16 = 53

    func connect(to address: IPAddressLiteral, port: UInt16) async -> ConnectOutcome {
        await SocketOperation.run(interrupted: { .interrupted }) { ConnectAttempt(operation: $0, address: address, port: port) }
    }

    func query(_ question: DNSQuestion, resolver: IPAddressLiteral) async -> CheckObservation {
        await SocketOperation.run(interrupted: { .timedOut }) {
            ResolverQuery(operation: $0, question: question, resolver: resolver, port: resolverPort)
        }
    }

    func ask(for site: WebsiteAddress, at address: IPAddressLiteral) async -> AttemptOutcome { await WebsiteRequest.run(site, at: address) }

    func lookUp(_ name: String) -> any HostLookup { SystemHostLookup(name) }
}

/// What is done with one socket. Called on the operation's queue only.
protocol SocketWork<Value>: AnyObject {
    associatedtype Value: Sendable
    func start()
    /// The answer when the task was cancelled; nil for the default one.
    var interrupted: Value? { get }
}

/// One socket and the answer it leads to. Everything happens on `queue`, and
/// the answer is given only after the socket is closed.
final class SocketOperation<Value: Sendable>: @unchecked Sendable {
    let queue = DispatchQueue(label: "zeo.check.socket")
    private(set) var descriptor: Int32 = -1
    private var source: (any DispatchSourceProtocol)?
    private var continuation: CheckedContinuation<Value, Never>?
    private var work: (any SocketWork<Value>)?
    private var isOver = false
    /// Takes the socket at the end, in place of closing it.
    var heir: OpenSocket?

    static func run(interrupted: @escaping @Sendable () -> Value, _ make: @escaping @Sendable (SocketOperation) -> any SocketWork<Value>) async -> Value {
        let operation = SocketOperation()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                operation.queue.async {
                    guard !operation.isOver else { return continuation.resume(returning: interrupted()) }
                    operation.continuation = continuation
                    let work = make(operation)
                    operation.work = work
                    work.start()
                }
            }
        } onCancel: {
            operation.queue.async { operation.end(operation.work?.interrupted ?? interrupted()) }
        }
    }

    /// Opens the socket and does `first` with it: its first use of the network,
    /// which must not wait. With a tunnel, the socket is bound to it before, and
    /// the tunnel's period cannot end in between. False when nothing was done.
    func begin(_ address: SocketAddress, type: Int32, tunnel: TunnelBinding?, _ first: (_ descriptor: Int32) -> Void) -> Bool {
        var isOpen = false
        func use() {
            isOpen = open(address, type: type, tunnel: tunnel)
            guard isOpen else { return }
            first(descriptor)
            tunnel?.didUse?(descriptor)
        }
        guard let tunnel else {
            use()
            return isOpen
        }
        return tunnel.whileCurrent(use) && isOpen
    }

    /// A non-blocking socket that no child process inherits.
    private func open(_ address: SocketAddress, type: Int32, tunnel: TunnelBinding?) -> Bool {
        descriptor = socket(address.family, type, 0)
        return descriptor >= 0
            && fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0
            && fcntl(descriptor, F_SETFL, O_NONBLOCK) == 0
            && tunnel?.bind(descriptor, family: address.family) != false
    }

    func watch(_ source: any DispatchSourceProtocol, _ handler: @escaping () -> Void) {
        self.source = source
        source.setEventHandler(handler: handler)
        source.activate()
    }

    /// The first call decides; later ones do nothing.
    func end(_ value: Value) {
        guard !isOver else { return }
        isOver = true
        let close = { [self] in
            if descriptor >= 0 {
                if let heir { heir.take(descriptor) } else { Darwin.close(descriptor) }
            }
            descriptor = -1
            work = nil
            continuation?.resume(returning: value)
            continuation = nil
        }
        // A socket may be closed only once its source has let go of it.
        if let source {
            source.setEventHandler(handler: nil)
            source.setCancelHandler(handler: close)
            source.cancel()
            self.source = nil
        } else {
            close()
        }
    }
}

/// A numeric address and port in the system's form.
struct SocketAddress {
    private var storage = sockaddr_storage()
    private let length: socklen_t
    var family: Int32 { Int32(storage.ss_family) }

    init(_ address: IPAddressLiteral, port: UInt16) {
        let bytes = address.bytes
        switch address.family {
        case .ipv4:
            length = socklen_t(MemoryLayout<sockaddr_in>.size)
            withUnsafeMutableBytes(of: &storage) { raw in
                raw.withMemoryRebound(to: sockaddr_in.self) {
                    $0[0].sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                    $0[0].sin_family = sa_family_t(AF_INET)
                    $0[0].sin_port = port.bigEndian
                    withUnsafeMutableBytes(of: &$0[0].sin_addr) { $0.copyBytes(from: bytes) }
                }
            }
        case .ipv6:
            length = socklen_t(MemoryLayout<sockaddr_in6>.size)
            withUnsafeMutableBytes(of: &storage) { raw in
                raw.withMemoryRebound(to: sockaddr_in6.self) {
                    $0[0].sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                    $0[0].sin6_family = sa_family_t(AF_INET6)
                    $0[0].sin6_port = port.bigEndian
                    withUnsafeMutableBytes(of: &$0[0].sin6_addr) { $0.copyBytes(from: bytes) }
                }
            }
        }
    }

    /// `connect(2)`; the error number, or 0.
    func connect(_ descriptor: Int32) -> Int32 {
        withUnsafeBytes(of: storage) { raw in
            raw.withMemoryRebound(to: sockaddr.self) { Darwin.connect(descriptor, $0.baseAddress, length) == 0 ? 0 : errno }
        }
    }

    /// The address in a `sockaddr`, or nil for another family.
    static func literal(_ address: UnsafePointer<sockaddr>) -> IPAddressLiteral? {
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            return address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { pointer in
                withUnsafeBytes(of: pointer.pointee.sin_addr) { IPAddressLiteral(bytes: Array($0)) }
            }
        case AF_INET6:
            return address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { pointer in
                withUnsafeBytes(of: pointer.pointee.sin6_addr) { IPAddressLiteral(bytes: Array($0)) }
            }
        default:
            return nil
        }
    }

    /// Both ends of a connected socket, as raw bytes; nil when it has no peer.
    static func ends(of descriptor: Int32) -> (local: [UInt8], peer: [UInt8])? {
        func read(_ call: (Int32, UnsafeMutablePointer<sockaddr>?, UnsafeMutablePointer<socklen_t>?) -> Int32) -> [UInt8]? {
            var storage = sockaddr_storage()
            var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let result = withUnsafeMutablePointer(to: &storage) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { call(descriptor, $0, &length) }
            }
            guard result == 0 else { return nil }
            return withUnsafeBytes(of: storage) { Array($0.prefix(Int(length))) }
        }
        guard let local = read(getsockname), let peer = read(getpeername) else { return nil }
        return (local, peer)
    }
}

/// A connected socket on its way from the attempt that opened it to whoever uses
/// it. Closed with this object, unless it was given away.
final class OpenSocket: @unchecked Sendable {
    private let lock = NSLock()
    private var descriptor: Int32 = -1

    func take(_ descriptor: Int32) { lock.withLock { self.descriptor = descriptor } }

    /// The socket, once: whoever asks has to close it. -1 when there is none.
    func give() -> Int32 {
        lock.withLock {
            defer { descriptor = -1 }
            return descriptor
        }
    }

    deinit { if descriptor >= 0 { Darwin.close(descriptor) } }
}

/// Opens one TCP connection and sends nothing over it.
final class ConnectAttempt: SocketWork {
    private unowned let operation: SocketOperation<ConnectOutcome>
    private let address: SocketAddress
    private let tunnel: TunnelBinding?
    /// Gets the socket if the connection was made; without one it is closed.
    private let heir: OpenSocket?
    let interrupted: ConnectOutcome? = nil

    init(
        operation: SocketOperation<ConnectOutcome>, address: IPAddressLiteral, port: UInt16, tunnel: TunnelBinding? = nil, heir: OpenSocket? = nil
    ) {
        self.operation = operation
        self.tunnel = tunnel
        self.heir = heir
        self.address = SocketAddress(address, port: port)
    }

    func start() {
        var code: Int32 = 0
        guard operation.begin(address, type: SOCK_STREAM, tunnel: tunnel, { code = address.connect($0) }) else { return operation.end(.notSent) }
        // Said at once, these come from this Mac's own routes. Later they can
        // be the answer of a router to an attempt that was sent.
        if code == ENETUNREACH || code == EHOSTUNREACH { return operation.end(.notSent) }
        guard code == EINPROGRESS || code == EINTR else { return decide(code) }
        operation.watch(DispatchSource.makeWriteSource(fileDescriptor: operation.descriptor, queue: operation.queue)) { [unowned self] in
            var code: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            let read = getsockopt(operation.descriptor, SOL_SOCKET, SO_ERROR, &code, &length)
            decide(read == 0 ? code : errno)
        }
    }

    private func decide(_ code: Int32) {
        switch code {
        case 0:
            // A local port nothing listens on can end up connected to itself.
            guard let ends = SocketAddress.ends(of: operation.descriptor), ends.local != ends.peer else { return operation.end(.failed) }
            operation.heir = heir
            operation.end(.connected)
        case ECONNREFUSED:
            operation.end(.refused)
        case ENETDOWN, EADDRNOTAVAIL:
            // Only this Mac says so, at whatever time.
            operation.end(.notSent)
        default:
            operation.end(.failed)
        }
    }
}

/// Sends one DNS query and waits for its answer. The socket is connected, so
/// the system hands over only what comes from the resolver's address and port.
final class ResolverQuery: SocketWork {
    /// Datagrams read in one run. A flood ends it instead of keeping it busy.
    static let maximumDatagrams = 64

    private unowned let operation: SocketOperation<CheckObservation>
    private let question: DNSQuestion
    private let address: SocketAddress
    private let tunnel: TunnelBinding?
    /// From the system's secure generator.
    private let id = UInt16.random(in: .min ... .max)
    private var ignored = 0

    var interrupted: CheckObservation? { ignored > 0 ? .noMatchingReply : .timedOut }

    init(
        operation: SocketOperation<CheckObservation>, question: DNSQuestion, resolver: IPAddressLiteral, port: UInt16,
        tunnel: TunnelBinding? = nil
    ) {
        self.operation = operation
        self.tunnel = tunnel
        self.question = question
        address = SocketAddress(resolver, port: port)
    }

    func start() {
        let query = question.encoded(id: id)
        var isSent = false
        let isOpen = operation.begin(address, type: SOCK_DGRAM, tunnel: tunnel) {
            isSent = address.connect($0) == 0 && send($0, query, query.count, 0) == query.count
        }
        guard isOpen, isSent else { return operation.end(.notSent) }
        operation.watch(DispatchSource.makeReadSource(fileDescriptor: operation.descriptor, queue: operation.queue)) { [unowned self] in receive() }
    }

    /// One datagram per event, so a cancellation gets its turn.
    private func receive() {
        // One byte more than allowed, so a longer datagram shows.
        var buffer = [UInt8](repeating: 0, count: DNSReply.maximumBytes + 1)
        let count = recv(operation.descriptor, &buffer, buffer.count, 0)
        guard count >= 0 else {
            switch errno {
            case EAGAIN, EINTR: return
            case ECONNREFUSED: return operation.end(.queryRefused)
            default: return operation.end(.lookupFailed)
            }
        }
        switch DNSReply(Array(buffer.prefix(count)), to: question, id: id) {
        case .notMatching:
            ignored += 1
            if ignored >= Self.maximumDatagrams { operation.end(.noMatchingReply) }
        case .malformed: operation.end(.malformedAnswer)
        case .truncated: operation.end(.truncatedAnswer)
        case .nameNotFound: operation.end(.nameNotFound)
        case .serverFailure: operation.end(.serverFailure)
        case .addresses(let addresses): operation.end(addresses.isEmpty ? .noAddress : .addresses(addresses))
        }
    }
}
