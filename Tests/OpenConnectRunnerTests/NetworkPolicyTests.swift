import Darwin
import COpenConnect
import EngineRunnerProtocol
@testable import OpenConnectRunnerCore
import Testing

@Test func productionReconnectIntervalUsesTheLibraryMinimum() {
    #expect(TunnelSession.reconnectIntervalSeconds == 10)
    #expect(TunnelSession.reconnectIntervalSeconds == Int32(RECONNECT_INTERVAL_MIN))
}

@Test func theTCPProtectHookInstallsTheFifteenSecondEstablishmentDeadline() throws {
    var pair: [Int32] = [-1, -1]
    try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
    defer { close(pair[0]); close(pair[1]) }
    let tcp = socket(AF_INET, SOCK_STREAM, 0)
    try #require(tcp >= 0)
    defer { close(tcp) }
    let control = try AuthControl(descriptor: pair[0])
    defer { control.detachCommandPipe() }
    control.captureInterruptSocket(tcp)
    var timeout: Int32 = 0
    var size = socklen_t(MemoryLayout<Int32>.size)
    #expect(getsockopt(tcp, IPPROTO_TCP, TCP_CONNECTIONTIMEOUT, &timeout, &size) == 0)
    #expect(timeout == 15)
    #expect(timeout == AuthControl.tcpConnectTimeoutSeconds)
    #expect(!control.protocolViolated)
}

@Test func aFailedTCPDeadlineOptionTakesTheProtocolCrashPath() throws {
    var pair: [Int32] = [-1, -1]
    try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
    defer { close(pair[0]); close(pair[1]) }
    let tcp = socket(AF_INET, SOCK_STREAM, 0)
    try #require(tcp >= 0)
    defer { close(tcp) }
    let control = try AuthControl(descriptor: pair[0])
    var called = false
    control.captureInterruptSocket(tcp, setConnectTimeout: { descriptor, timeout in
        #expect(descriptor == tcp)
        #expect(timeout.pointee == 15)
        called = true
        errno = ENOPROTOOPT
        return -1
    })
    #expect(called)
    #expect(control.isCancelled)
    #expect(control.protocolViolated)
}

@Test func theTCPDeadlineHookLeavesUDPUnchanged() throws {
    var pair: [Int32] = [-1, -1]
    try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0)
    defer { close(pair[0]); close(pair[1]) }
    let udp = socket(AF_INET, SOCK_DGRAM, 0)
    try #require(udp >= 0)
    defer { close(udp) }
    let control = try AuthControl(descriptor: pair[0])
    var called = false
    control.captureInterruptSocket(udp, setConnectTimeout: { _, _ in called = true; return -1 })
    #expect(!called)
    #expect(!control.isCancelled)
    #expect(!control.protocolViolated)
}
