#if DEBUG
import Darwin
import Foundation
import VPNCore
@testable import OpenConnectRunnerCore

enum DesktopRouteProbe {
    struct Observation: Codable {
        let unusable: Bool
        let result: Result
    }
    enum Result: String, Codable {
        case connected, addressNotAvailable, noRoute, invalid, refused, other
        init(errno code: Int32) {
            switch code {
            case 0: self = .connected
            case EADDRNOTAVAIL: self = .addressNotAvailable
            case ENETUNREACH, EHOSTUNREACH: self = .noRoute
            case EINVAL: self = .invalid
            case EACCES, EPERM: self = .refused
            default: self = .other
            }
        }
    }

    static func run(_ body: Data) throws -> Observation {
        guard let fields = try JSONSerialization.jsonObject(with: body) as? [String: Any],
              Set(fields.keys) == ["candidate"], fields["candidate"] as? String == "ipv4" else {
            throw FixtureFailure.configuration
        }
        let endpoint = try VPNEndpoint(host: "198.51.100.77", port: 443)
        var destination = sockaddr_in()
        destination.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        destination.sin_family = sa_family_t(AF_INET)
        destination.sin_port = UInt16(443).bigEndian
        guard endpoint.host.withCString({ inet_pton(AF_INET, $0, &destination.sin_addr) }) == 1 else {
            throw FixtureFailure.configuration
        }
        let code = withUnsafePointer(to: &destination) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                RouteProbe.connectResult($0, length: socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        // Both calls use the production default, without a syscall seam.
        return Observation(unusable: RouteProbe.isUnusable(endpoint), result: Result(errno: code))
    }

    static func selfTest() throws {
        for body in [Data("{}".utf8), Data("{\"candidate\":\"private-host\"}".utf8),
                     Data("{\"candidate\":\"ipv4\",\"extra\":true}".utf8)] {
            do { _ = try run(body); throw FixtureFailure.protocolViolation }
            catch FixtureFailure.configuration {}
        }
        for (code, result) in [(Int32(0), Result.connected), (EADDRNOTAVAIL, .addressNotAvailable),
                               (ENETUNREACH, .noRoute), (EINVAL, .invalid), (EPERM, .refused), (EIO, .other)] {
            guard Result(errno: code) == result else { throw FixtureFailure.protocolViolation }
        }
        var address = in_addr(s_addr: UInt32(INADDR_LOOPBACK).bigEndian)
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        guard inet_ntop(AF_INET, &address, &buffer, socklen_t(buffer.count)) != nil else { throw FixtureFailure.configuration }
        let host = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        guard !RouteProbe.isUnusable(try VPNEndpoint(host: host, port: 443)) else { throw FixtureFailure.protocolViolation }
    }
}
#endif
