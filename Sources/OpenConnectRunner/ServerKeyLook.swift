import COpenConnect
import Darwin
import EngineRunnerProtocol
import Foundation
import VPNCore

/// Looks at a server's certificate with one TLS handshake. It gets no secret,
/// configures no client certificate, never accepts the server's certificate,
/// and has no code that sends or reads application data.
enum ServerKeyLook {
    /// One address or one handshake. The app ends the whole look earlier.
    static let stepTimeoutMilliseconds: Int32 = 10_000

    /// `acceptCertificate` is a test seam: it completes the handshake, to
    /// prove that nothing is sent even then.
    static func run(
        _ endpoint: VPNEndpoint, routeProbe: (VPNEndpoint) -> Bool = { RouteProbe.isUnusable($0) },
        socketSetup: (Int32) -> Void = { _ in }, acceptCertificate: Bool = false
    ) -> AuthRunnerEvent {
        guard let descriptor = connect(to: endpoint, socketSetup: socketSetup) else {
            return .failed(routeProbe(endpoint) ? .gatewayRouteUnusable : .gatewayUnreachable)
        }
        defer { close(descriptor) }
        let look = UnsafeMutablePointer<server_key_look>.allocate(capacity: 1)
        defer { look.deallocate() }
        look.initialize(to: server_key_look())
        let result = endpoint.host.withCString {
            server_key_look(descriptor, $0, UInt32(stepTimeoutMilliseconds), acceptCertificate ? 1 : 0, look)
        }
        switch result {
        case Int32(SERVER_KEY_LOOK_SEEN.rawValue):
            guard let sighting = sighting(from: look) else { return .failed(.engineExited) }
            return .serverKey(sighting)
        case Int32(SERVER_KEY_LOOK_NO_TLS.rawValue): return .failed(.gatewayUnreachable)
        default: return .failed(.engineExited)
        }
    }

    private static func sighting(from look: UnsafeMutablePointer<server_key_look>) -> ServerKeySighting? {
        let digest = withUnsafeBytes(of: &look.pointee.digest) { Data($0) }
        guard let pin = ServerPin(rawValue: ServerPin.prefix + digest.base64EncodedString()) else { return nil }
        let lengths = withUnsafeBytes(of: &look.pointee.lengths) { Array($0.bindMemory(to: Int.self)) }
        let used = lengths.prefix(Int(look.pointee.count))
        guard used.reduce(0, +) <= Int(SERVER_KEY_LOOK_CHAIN_BYTES), let chain = server_key_look_chain(look) else { return nil }
        let bytes = UnsafeBufferPointer(start: chain, count: Int(SERVER_KEY_LOOK_CHAIN_BYTES))
        var offset = 0
        let certificates = used.map { length in
            defer { offset += length }
            return Array(bytes[offset..<(offset + length)])
        }
        return try? ServerKeySighting(pin: pin, certificates: certificates, chainOmitted: look.pointee.chain_omitted != 0)
    }

    /// The first address that accepts a connection, in the resolver's order.
    private static func connect(to endpoint: VPNEndpoint, socketSetup: (Int32) -> Void) -> Int32? {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var addresses: UnsafeMutablePointer<addrinfo>?
        let code = endpoint.host.withCString { host in
            String(endpoint.port).withCString { getaddrinfo(host, $0, &hints, &addresses) }
        }
        guard code == 0, let first = addresses else { return nil }
        defer { freeaddrinfo(first) }
        var current: UnsafeMutablePointer<addrinfo>? = first
        while let address = current {
            if let descriptor = connect(to: address.pointee, socketSetup: socketSetup) { return descriptor }
            current = address.pointee.ai_next
        }
        return nil
    }

    private static func connect(to address: addrinfo, socketSetup: (Int32) -> Void) -> Int32? {
        let descriptor = socket(address.ai_family, address.ai_socktype, address.ai_protocol)
        guard descriptor >= 0 else { return nil }
        socketSetup(descriptor)
        var on: Int32 = 1
        let flags = fcntl(descriptor, F_GETFL)
        guard flags >= 0, fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0,
              fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0,
              setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0,
              finishConnect(descriptor, Darwin.connect(descriptor, address.ai_addr, address.ai_addrlen)),
              fcntl(descriptor, F_SETFL, flags) == 0
        else {
            close(descriptor)
            return nil
        }
        return descriptor
    }

    private static func finishConnect(_ descriptor: Int32, _ result: Int32) -> Bool {
        if result == 0 { return true }
        guard errno == EINPROGRESS || errno == EINTR else { return false }
        let deadline = ContinuousClock.now + .milliseconds(Int(stepTimeoutMilliseconds))
        var ready = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
        while true {
            let left = ContinuousClock.now.duration(to: deadline)
            guard left > .zero else { return false }
            let milliseconds = left.components.seconds * 1_000 + left.components.attoseconds / 1_000_000_000_000_000
            let count = poll(&ready, 1, Int32(milliseconds) + 1)
            if count > 0 { break }
            if count == 0 || errno != EINTR { return false }
        }
        var failure: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        return getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &failure, &length) == 0 && failure == 0
    }
}
