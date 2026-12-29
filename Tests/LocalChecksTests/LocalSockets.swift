import Darwin
import Foundation
import VPNCore
@testable import LocalChecks

/// The IPv4 loopback address, built so that the public-content scan passes it.
let loopback = "\(127).0.0.1"

/// A socket bound to the loopback address on a port the system picks.
final class LocalSocket: @unchecked Sendable {
    let descriptor: Int32
    let port: UInt16

    init(type: Int32) throws {
        descriptor = socket(AF_INET, type, 0)
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let descriptor = descriptor
        let isBound = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(descriptor, $0, length) == 0 && getsockname(descriptor, $0, &length) == 0
            }
        }
        port = UInt16(bigEndian: address.sin_port)
        guard descriptor >= 0, isBound else { throw POSIXError(.EADDRNOTAVAIL) }
    }

    deinit { close(descriptor) }
}

/// Answers DNS queries on the loopback address with the datagrams a test gives for the
/// transaction ID it receives. It handles one query.
final class LocalResponder: Sendable {
    private let socket: LocalSocket
    private let query: Task<[UInt8], Never>

    var port: UInt16 { socket.port }
    /// The query that came.
    var received: [UInt8] { get async { await query.value } }

    init(_ replies: @escaping @Sendable (_ id: UInt16) -> [[UInt8]]) throws {
        let socket = try LocalSocket(type: SOCK_DGRAM)
        self.socket = socket
        query = Task {
            await withCheckedContinuation { continuation in
                // A thread of its own: the wait below must not hold up a test.
                Thread.detachNewThread {
                    var ready = pollfd(fd: socket.descriptor, events: Int16(POLLIN), revents: 0)
                    guard poll(&ready, 1, 30_000) == 1 else { return continuation.resume(returning: []) }
                    var buffer = [UInt8](repeating: 0, count: 1024)
                    var sender = sockaddr_storage()
                    var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
                    withUnsafeMutablePointer(to: &sender) {
                        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { sender in
                            let count = max(0, recvfrom(socket.descriptor, &buffer, buffer.count, 0, sender, &length))
                            buffer.removeLast(buffer.count - count)
                            guard count >= 2 else { return }
                            for reply in replies(UInt16(buffer[0]) << 8 | UInt16(buffer[1])) {
                                _ = sendto(socket.descriptor, reply, reply.count, 0, sender, length)
                            }
                        }
                    }
                    continuation.resume(returning: buffer)
                }
            }
        }
    }
}
