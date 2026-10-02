import Darwin
import VPNCore

/// A UDP connect selects a route/source address but sends no packet. Errno
/// from a failed library TCP connect is not preserved, so this probes only
/// candidates already classified as eligible transport failures.
enum RouteProbe {
    static func isUnusable(
        _ endpoint: VPNEndpoint,
        connectCall: (Int32, UnsafePointer<sockaddr>, socklen_t) -> Int32 = { Darwin.connect($0, $1, $2) }
    ) -> Bool {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        var addresses: UnsafeMutablePointer<addrinfo>?
        let code = endpoint.host.withCString { host in
            String(endpoint.port).withCString { getaddrinfo(host, $0, &hints, &addresses) }
        }
        guard code == 0, let first = addresses else { return false }
        defer { freeaddrinfo(first) }
        var current: UnsafeMutablePointer<addrinfo>? = first
        var unusable = false
        while let address = current {
            let value = address.pointee
            if let pointer = value.ai_addr {
                let code = connectResult(pointer, length: value.ai_addrlen, connectCall: connectCall)
                unusable = unusable || code == EADDRNOTAVAIL
            }
            current = value.ai_next
        }
        return unusable
    }

    /// The syscall seam returns the captured errno, before descriptor cleanup.
    static func connectResult(
        _ address: UnsafePointer<sockaddr>, length: socklen_t,
        connectCall: (Int32, UnsafePointer<sockaddr>, socklen_t) -> Int32 = { Darwin.connect($0, $1, $2) },
        closeCall: (Int32) -> Void = { _ = Darwin.close($0) }
    ) -> Int32 {
        let descriptor = socket(Int32(address.pointee.sa_family), SOCK_DGRAM, 0)
        guard descriptor >= 0 else { return errno }
        defer { closeCall(descriptor) }
        return connectCall(descriptor, address, length) == 0 ? 0 : errno
    }
}
