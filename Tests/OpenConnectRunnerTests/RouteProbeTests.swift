import COpenConnect
import Darwin
@testable import OpenConnectRunnerCore
import Testing

@Test func routeProbeCapturesEADDRNOTAVAILBeforeClosingItsSocket() throws {
    var destination = sockaddr_in()
    destination.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    destination.sin_family = sa_family_t(AF_INET)
    destination.sin_port = UInt16(443).bigEndian
    #expect("192.0.2.1".withCString { inet_pton(AF_INET, $0, &destination.sin_addr) } == 1)
    var descriptor: Int32 = -1
    var closed = false
    let code = withUnsafePointer(to: &destination) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            RouteProbe.connectResult($0, length: socklen_t(MemoryLayout<sockaddr_in>.size), connectCall: { socket, _, _ in
                    descriptor = socket
                    errno = EADDRNOTAVAIL
                    return -1
                }, closeCall: { socket in
                    #expect(socket == descriptor)
                    _ = close(socket)
                    closed = true
                    errno = EIO
                })
        }
    }
    #expect(descriptor >= 0)
    #expect(code == EADDRNOTAVAIL)
    #expect(closed)
    // Do not reuse the closed number to assert EBADF: another test could
    // allocate it. The captured errno is the probe's observable result.
}

@Test func realUDPConnectSendsNoDatagram() throws {
    let receiver = socket(AF_INET, SOCK_DGRAM, 0)
    try #require(receiver >= 0)
    defer { close(receiver) }
    var destination = sockaddr_in()
    destination.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    destination.sin_family = sa_family_t(AF_INET)
    destination.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
    let bound = withUnsafePointer(to: &destination) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(receiver, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
    }
    try #require(bound == 0)
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let named = withUnsafeMutablePointer(to: &destination) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(receiver, $0, &length) }
    }
    try #require(named == 0)
    let code = withUnsafePointer(to: &destination) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { RouteProbe.connectResult($0, length: length) }
    }
    #expect(code == 0)
    var ready = pollfd(fd: receiver, events: Int16(POLLIN), revents: 0)
    #expect(poll(&ready, 1, 100) == 0)
}

@Test func onlyAllowlistedProgressFormatsHaveClasses() {
    #expect(copenconnect_classify_format("SSL connection failure: %s\n") == Int32(COPENCONNECT_TLS_FAILED.rawValue))
    #expect(copenconnect_classify_format("Failed to reconnect to host %s: %s\n") == Int32(COPENCONNECT_CONNECT_FAILED.rawValue))
    #expect(copenconnect_classify_format("SAML %s authentication is required via %s\n") == Int32(COPENCONNECT_SAML_REQUIRED.rawValue))
    #expect(copenconnect_classify_format("Reconnect gave different IPv6 address (%s != %s)\n") == Int32(COPENCONNECT_IP_CHANGED.rawValue))
    #expect(copenconnect_classify_format("Cookie is no longer valid, ending session\n") == Int32(COPENCONNECT_SESSION_REJECTED.rawValue))
    #expect(copenconnect_classify_format("SSL negotiation with %s\n") == Int32(COPENCONNECT_TLS_NEGOTIATION.rawValue))
    for format in ["GPST Dead Peer Detection detected dead peer!\n", "GlobalProtect rekey due\n",
                   "Read error on %s session: %s\n", "Write error on %s session: %s\n"] {
        #expect(copenconnect_classify_format(format) == Int32(COPENCONNECT_RECONNECT_DUE.rawValue))
    }
    #expect(copenconnect_classify_format("GlobalProtect HIP check due\n") == 0)
    #expect(copenconnect_classify_format("%s\n") == 0)
    #expect(copenconnect_classify_format("unrecognized secret %s") == 0)
}
