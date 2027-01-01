import Darwin
import COpenConnect
import EngineRunnerProtocol
import Foundation
import OpenConnectRunnerTestSupport
@testable import OpenConnectRunnerCore
import TestFolders
import Testing
import VPNCore

private final class TunnelGateway: @unchecked Sendable {
    let pointer: OpaquePointer
    let host: String
    let port: UInt16
    let pin: ServerPin
    private let responded = DispatchSemaphore(value: 0)
    private let release = DispatchSemaphore(value: 0)
    private let finished = DispatchSemaphore(value: 0)
    private let reconnectAllowed = DispatchSemaphore(value: 0)
    private let reconnectAccepted = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var code: Int32?

    init(refusalLease: Bool = false) throws {
        var error: Int32 = 0
        let value = refusalLease ? fake_gateway_new_with_refusal_lease(&error) : fake_gateway_new(&error)
        pointer = try #require(value)
        host = String(cString: fake_gateway_host(pointer))
        port = fake_gateway_port(pointer)
        pin = try #require(ServerPin(rawValue: String(cString: fake_gateway_pin(pointer))))
    }

    func start(status: Int32 = 200, headers: String = defaultHeaders, isCut: Bool = false, expectHandshakeFailure: Bool = false) {
        Thread {
            var result = fake_gateway_read_request(self.pointer)
            if expectHandshakeFailure {
                result = result < 0 && fake_gateway_request_bytes(self.pointer) == 0 ? 0 : -EINVAL
            }
            if !expectHandshakeFailure {
                if result == 0 && fake_gateway_request_contains(self.pointer, "CONNECT /CSCOSSLC/tunnel") != 1 { result = -EINVAL }
                if result == 0 && fake_gateway_request_contains(self.pointer, "fixture-cookie") != 1 { result = -EINVAL }
                if result == 0 {
                    result = headers.withCString { isCut ? fake_gateway_cstp_cut_response(self.pointer, $0) : fake_gateway_cstp_response(self.pointer, status, $0) }
                }
            }
            self.responded.signal()
            if self.release.wait(timeout: .now() + 30) != .success { result = -ETIMEDOUT }
            fake_gateway_close_connection(self.pointer)
            self.lock.lock(); self.code = result; self.lock.unlock()
            self.finished.signal()
        }.start()
    }

    func startReconnect(headers: String = defaultHeaders, rotateKey: Bool = false, holdHandshake: Bool = false, holdResponse: Bool = false, refuseReconnect: Bool = false, answersRescue: Bool = false, expectedCookie: String = "fixture-cookie") {
        Thread {
            var result = fake_gateway_read_request(self.pointer)
            if result == 0 && fake_gateway_request_contains(self.pointer, expectedCookie) != 1 { result = -EINVAL }
            if result == 0 { result = defaultHeaders.withCString { fake_gateway_cstp_response(self.pointer, 200, $0) } }
            self.responded.signal()
            if self.reconnectAllowed.wait(timeout: .now() + 30) != .success { result = -ETIMEDOUT }
            fake_gateway_close_connection(self.pointer)
            if refuseReconnect { result = fake_gateway_stop_listening(self.pointer) }
            if result == 0 && rotateKey { result = fake_gateway_rotate_server_key(self.pointer) }
            if result == 0 && !refuseReconnect {
                result = holdHandshake ? fake_gateway_accept_without_tls(self.pointer) : fake_gateway_read_request(self.pointer)
            }
            self.reconnectAccepted.signal()
            if result == 0 && !holdHandshake && !refuseReconnect && !rotateKey && fake_gateway_request_contains(self.pointer, expectedCookie) != 1 { result = -EINVAL }
            if rotateKey {
                if result < 0 && fake_gateway_request_bytes(self.pointer) == 0 { result = 0 }
                else { result = -EINVAL }
            } else if result == 0 && !holdHandshake && !holdResponse && !refuseReconnect {
                result = headers.withCString { fake_gateway_cstp_response(self.pointer, 200, $0) }
            }
            if result == 0 && answersRescue {
                result = holdHandshake ? 0 : fake_gateway_wait_client_gone(self.pointer)
                if result == 0 { result = fake_gateway_read_request(self.pointer) }
                if result == 0 && fake_gateway_request_contains(self.pointer, expectedCookie) != 1 { result = -EINVAL }
                if result == 0 { result = headers.withCString { fake_gateway_cstp_response(self.pointer, 200, $0) } }
            }
            if self.release.wait(timeout: .now() + 30) != .success { result = -ETIMEDOUT }
            fake_gateway_close_connection(self.pointer)
            self.lock.lock(); self.code = result; self.lock.unlock()
            self.finished.signal()
        }.start()
    }
    private var espOffer: String {
        let key = "<bits>128</bits><val>\(String(repeating: "11", count: 16))</val>"
        let auth = "<bits>160</bits><val>\(String(repeating: "22", count: 20))</val>"
        return "<gw-address>\(host)</gw-address><ipsec><udp-port>9</udp-port><ipsec-mode>esp-tunnel</ipsec-mode><enc-algo>aes-128-cbc</enc-algo><hmac-algo>sha1</hmac-algo><c2s-spi>0x11111111</c2s-spi><s2c-spi>0x22222222</s2c-spi><akey-s2c>\(auth)</akey-s2c><ekey-s2c>\(key)</ekey-s2c><akey-c2s>\(auth)</akey-c2s><ekey-c2s>\(key)</ekey-c2s></ipsec>"
    }
    func triggerReconnect() { reconnectAllowed.signal() }
    func waitForReconnect() throws {
        try #require(reconnectAccepted.wait(timeout: .now() + 15) == .success)
    }

    /// `offersESP` pushes ESP keys. `reconnect` closes the first tunnel when
    /// triggered, then answers a second session, accepts its tunnel request
    /// and never answers, or refuses every new connection. After a silent one
    /// a third session is answered, stays silent, has its cookie refused, or
    /// finds another server key: then no byte of a request may come. `routes`
    /// is more XML for the configuration; `cut` ends the text right after it,
    /// with the length of what is there or without one.
    enum GlobalProtectCut { case none, withLength, untilClose }
    enum GlobalProtectReconnect { case none, answered, silentTunnel, refused, silentThenAnswered, silentTwice, silentThenRejected, silentThenRekeyed }
    func startGlobalProtect(suffixes: [String] = ["example.com"], routes: String = "", cut: GlobalProtectCut = .none, rejectedCookie: Bool = false, offersESP: Bool = false, reconnect: GlobalProtectReconnect = .none) {
        Thread {
            let search = suffixes.map { "<member>\($0)</member>" }.joined()
            let steps = [
                ("POST /ssl-vpn/getconfig.esp", "<response><ip-address>192.0.2.10</ip-address><netmask>255.255.255.0</netmask><mtu>1400</mtu><ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url><dns><member>192.0.2.53</member></dns><dns-suffix>\(search)</dns-suffix>\(offersESP ? self.espOffer : "")\(routes)\(cut == .none ? "</response>" : "")"),
                ("POST /ssl-vpn/hipreportcheck.esp", "<response><hip-report-needed>no</hip-report-needed></response>"),
            ]
            var result: Int32 = 0
            func serve(answersTunnel: Bool, rejects: Bool, refusesTunnel: Bool = false) {
                for (request, xml) in steps {
                    if result == 0 { result = fake_gateway_read_request(self.pointer) }
                    if result == 0 && fake_gateway_request_contains(self.pointer, request) != 1 { result = -EINVAL }
                    if result == 0 && fake_gateway_request_contains(self.pointer, "fixture-cookie") != 1 { result = -EINVAL }
                    if result == 0 {
                        let endsWithConnection = cut == .untilClose && request.contains("getconfig")
                        result = endsWithConnection ? fake_gateway_respond_until_close(self.pointer, xml) : fake_gateway_respond_status(self.pointer, rejects ? 512 : 200, xml)
                    }
                    if rejects { return }
                }
                if result == 0 { result = fake_gateway_read_request(self.pointer) }
                if result == 0 && fake_gateway_request_contains(self.pointer, "GET /ssl-tunnel-connect.sslvpn?") != 1 { result = -EINVAL }
                // What the library takes as a refused cookie in a reconnect.
                if result == 0 && refusesTunnel { result = fake_gateway_respond_status(self.pointer, 502, "") }
                if result == 0 && answersTunnel { result = fake_gateway_gp_tunnel_response(self.pointer) }
            }
            serve(answersTunnel: true, rejects: rejectedCookie)
            self.responded.signal()
            if reconnect != .none {
                if self.reconnectAllowed.wait(timeout: .now() + 30) != .success { result = -ETIMEDOUT }
                fake_gateway_close_connection(self.pointer)
                if reconnect == .refused { result = fake_gateway_stop_listening(self.pointer) }
                else { serve(answersTunnel: reconnect == .answered, rejects: rejectedCookie) }
                self.reconnectAccepted.signal()
                if [.silentThenAnswered, .silentTwice, .silentThenRejected, .silentThenRekeyed].contains(reconnect) {
                    // Only the client's own leaving proves the rescue.
                    if result == 0 { result = fake_gateway_wait_client_gone(self.pointer) }
                    if reconnect == .silentThenRekeyed {
                        if result == 0 { result = fake_gateway_rotate_server_key(self.pointer) }
                        if result == 0 { result = fake_gateway_read_request(self.pointer) < 0 && fake_gateway_request_bytes(self.pointer) == 0 ? 0 : -EINVAL }
                    } else {
                        serve(answersTunnel: reconnect == .silentThenAnswered, rejects: false, refusesTunnel: reconnect == .silentThenRejected)
                    }
                }
            }
            if self.release.wait(timeout: .now() + 30) != .success { result = -ETIMEDOUT }
            fake_gateway_close_connection(self.pointer)
            self.lock.lock(); self.code = result; self.lock.unlock()
            self.finished.signal()
        }.start()
    }

    func finish() throws {
        release.signal()
        try #require(finished.wait(timeout: .now() + 30) == .success)
        lock.lock(); let result = code; lock.unlock()
        #expect(result == 0)
    }
    /// The CSTP response went out; the gateway thread now waits, so the
    /// caller owns the TLS session until `finish`.
    func waitResponded() throws { try #require(responded.wait(timeout: .now() + 15) == .success) }
    func sendPacket(_ bytes: [UInt8]) throws {
        try #require(responded.wait(timeout: .now() + 15) == .success)
        try bytes.withUnsafeBufferPointer { packet in
            try #require(fake_gateway_cstp_packet(pointer, packet.baseAddress, UInt32(packet.count)) == 0)
        }
    }
    deinit { fake_gateway_free(pointer) }
}

private let defaultHeaders = """
X-CSTP-Version: 1\r
X-CSTP-Address: 192.0.2.10\r
X-CSTP-Netmask: 255.255.255.0\r
X-CSTP-MTU: 1400\r
X-CSTP-Keepalive: 60\r
X-CSTP-DPD: 60\r
X-CSTP-DNS: 192.0.2.53\r
X-CSTP-Default-Domain: example.com\r
X-CSTP-Split-DNS: vpn.example.com\r
X-CSTP-Split-Include: 198.51.100.0/255.255.255.0\r

"""

private final class TunnelRunnerFixture: @unchecked Sendable {
    let helper: Int32
    let runner: Int32
    let tunnel: Int32
    let packets: Int32
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var status: Int32?
    private let traceLock = NSLock()
    private var traceLabels: [String] = []
    /// Runs on the thread that traced, before it goes on. Set before `start`.
    var onTrace: (@Sendable (String) -> Void)?
    private let started = ContinuousClock.now
    init() throws {
        var commands: [Int32] = [-1, -1]
        var traffic: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &commands) == 0)
        try #require(socketpair(AF_UNIX, SOCK_DGRAM, 0, &traffic) == 0)
        helper = commands[0]; runner = commands[1]
        tunnel = traffic[0]; packets = traffic[1]
        var timeout = timeval(tv_sec: 15, tv_usec: 0)
        try #require(setsockopt(helper, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0)
    }
    func start(identityDescriptor: Int32 = -1, tunnelDescriptor: Int32? = nil, unusableRoute: Bool = false, reconnectTimeout: Int32 = 60, globalProtectTLSOnly: Bool = false, stallLimit: DispatchTimeInterval = .seconds(60)) {
        Thread {
            let result = OpenConnectRunnerMain.runTunnel(on: self.runner, tunnelDescriptor: tunnelDescriptor ?? self.tunnel, identityDescriptor: identityDescriptor, routeProbe: { _ in unusableRoute }, reconnectTimeout: reconnectTimeout, reconnectInterval: 1, globalProtectTLSOnly: globalProtectTLSOnly, stallLimit: stallLimit, trace: { self.record($0) })
            self.lock.lock(); self.status = result; self.lock.unlock()
            _ = shutdown(self.runner, SHUT_WR)
            self.done.signal()
        }.start()
    }
    private func record(_ label: String) {
        defer { onTrace?(label) }
        traceLock.lock(); defer { traceLock.unlock() }
        if traceLabels.count == 96 { traceLabels.removeFirst() }
        let elapsed = started.duration(to: .now).components
        traceLabels.append("\(elapsed.seconds * 1_000 + elapsed.attoseconds / 1_000_000_000_000_000)ms \(label)")
    }
    func transitions() -> String {
        traceLock.lock(); defer { traceLock.unlock() }
        return traceLabels.joined(separator: ", ")
    }
    func finish(expected: Int32 = 0) throws {
        try #require(done.wait(timeout: .now() + 30) == .success)
        lock.lock(); let result = status; lock.unlock()
        #expect(result == expected)
        #expect(result.map { !(200...211).contains($0) } == true)
        #expect(throws: RunnerProtocolError.endOfStream) { try tunnelEvent(self) }
    }
    deinit { close(helper); close(runner); close(tunnel); close(packets) }
}

private func tunnelCookie(_ value: String = "fixture-cookie") throws -> SecretBytes {
    var builder = try SecretBytesBuilder(capacity: value.utf8.count)
    for byte in value.utf8 { try builder.append(byte) }
    return builder.finish()
}

private func startTunnel(_ runner: TunnelRunnerFixture, _ gateway: TunnelGateway, certificatePassphrase: String? = nil, engineProtocol: OpenConnectProtocol = .anyConnect, cookie: String? = nil) throws {
    var passphrase: SecretBytes?
    if let certificatePassphrase {
        var builder = try SecretBytesBuilder(capacity: certificatePassphrase.utf8.count)
        for byte in certificatePassphrase.utf8 { try builder.append(byte) }
        passphrase = builder.finish()
    }
    let command = try TunnelStartCommand(
        engineProtocol: engineProtocol, connectURL: EngineConnectURL(rawValue: "https://localhost:\(gateway.port)/")!,
        gatewayAddress: IPAddressLiteral(rawValue: gateway.host)!, serverPin: gateway.pin,
        cookie: tunnelCookie(cookie ?? (engineProtocol == .anyConnect ? "fixture-cookie" : "user=fixture-login&authcookie=fixture-cookie&portal=fixture-portal")), certificatePassphrase: passphrase.take()
    )
    let request = TunnelRunnerCommand.tunnelStart(command)
    let frame = try RunnerFrameCodec.encode(request)
    try RunnerFrameIO.writeFrame(frame, to: runner.helper, stream: .helperToTunnel)
}

private func tunnelEvent(_ runner: TunnelRunnerFixture, includeDiagnostics: Bool = false) throws -> TunnelRunnerEvent {
    var budget = RunnerStreamBudget()
    while true {
        let frame = try RunnerFrameIO.readFrame(from: runner.helper, stream: .tunnelToHelper, budget: &budget)
        let event = try frame.withUnsafeBytes { try RunnerFrameCodec.decodeTunnelEvent($0) }
        if case .diagnostic(let line) = event, !includeDiagnostics {
            #expect(line.rawValue.utf8.count <= EngineDiagnosticLine.maximumBytes)
            continue
        }
        return event
    }
}

private func stopTunnel(_ runner: TunnelRunnerFixture) throws { try send(.stop, to: runner) }

private func send(_ command: consuming TunnelRunnerCommand, to runner: TunnelRunnerFixture) throws {
    let frame = try RunnerFrameCodec.encode(command)
    try RunnerFrameIO.writeFrame(frame, to: runner.helper, stream: .helperToTunnel)
}

@Test func realCSTPUsesExternalDescriptorAndReportsTypedMetadata() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start()
    runner.start()
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    let event = try tunnelEvent(runner)
    guard case .up(let metadata) = event else { Issue.record("expected up metadata"); return }
    #expect(metadata.ipv4?.address.rawValue == "192.0.2.10")
    #expect(metadata.mtu == 1400)
    #expect(metadata.dnsServers.map(\.rawValue) == ["192.0.2.53"])
    #expect(metadata.ipv4SplitInclude.map(\.rawValue) == ["198.51.100.0/24"])
    #expect(metadata.gatewayAddress.rawValue == gateway.host)
    try stopTunnel(runner)
    let terminal = try tunnelEvent(runner)
    #expect(terminal == .exited(.engineExited))
    try runner.finish()
    try gateway.finish()
}

@Test func rejectedCookieHasTheSessionRejectedCode() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(status: 401, headers: "")
    runner.start()
    try startTunnel(runner, gateway)
    let terminal = try tunnelEvent(runner)
    #expect(terminal == .exited(.sessionRejected))
    if terminal != .exited(.sessionRejected) {
        Issue.record("rejected-cookie port=\(gateway.port), stage=\(fake_gateway_stage(gateway.pointer)); fixed transitions: \(runner.transitions())")
    }
    try runner.finish()
    try gateway.finish()
}

@Test func invalidPushedMetadataEndsBeforeAnUpFrame() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(headers: defaultHeaders.replacingOccurrences(of: "255.255.255.0", with: "255.0.255.0"))
    runner.start()
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    #expect(try tunnelEvent(runner) == .exited(.invalidMetadata))
    try runner.finish()
    try gateway.finish()
}

@Test func incomingCSTPPacketHasMacOSAddressFamilyFraming() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(); runner.start()
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    let packet: [UInt8] = [0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 10]
    try gateway.sendPacket(packet)
    var ready = pollfd(fd: runner.packets, events: Int16(POLLIN), revents: 0)
    try #require(poll(&ready, 1, 5000) > 0)
    var received = [UInt8](repeating: 0, count: 64)
    let bytes = received.withUnsafeMutableBytes { read(runner.packets, $0.baseAddress, $0.count) }
    #expect(bytes == packet.count + 4)
    var family = UInt32(AF_INET).bigEndian
    let prefix = withUnsafeBytes(of: &family) { Array($0) }
    #expect(Array(received.prefix(Int(bytes))) == prefix + packet)
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

/// The native hook has no context, so the one test that sets it uses these.
nonisolated(unsafe) private var dataPhaseHookStop: Int32 = -1
nonisolated(unsafe) private var dataPhaseHookPoint: Int32 = 0
/// 0 none, 1 make the stop readable, 2 move the clock past the deadline.
nonisolated(unsafe) private var dataPhaseHookMode = 0

/// Measurement 18's in-tunnel phase at the native boundary: the stop channel
/// and the deadline are checked before every TLS operation, so neither data
/// already buffered inside TLS nor a ready socket bypasses them.
@Test func dataPhaseStopAndDeadlineWinOverBufferedData() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(); runner.start()
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    try gateway.waitResponded()
    var stop: [Int32] = [-1, -1]
    try #require(pipe(&stop) == 0)
    defer { close(stop[0]); close(stop[1]) }
    try #require(fake_gateway_data_phase(gateway.pointer) == 0)
    // The client sends one IPv4 packet into the tunnel: one CSTP data frame.
    var family = UInt32(AF_INET).bigEndian
    let packet: [UInt8] = [0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 10, 192, 0, 2, 1]
    let framed = withUnsafeBytes(of: &family) { Array($0) } + packet
    #expect(framed.withUnsafeBytes { write(runner.packets, $0.baseAddress, $0.count) } == framed.count)
    // Read only the first 4 bytes: the rest of the record stays buffered in TLS.
    var buffer = [UInt8](repeating: 0, count: 64)
    #expect(fake_gateway_data_recv(gateway.pointer, &buffer, 4, 5_000, stop[0]) == 4)
    #expect(Array(buffer.prefix(4)) == [0x53, 0x54, 0x46, 1])
    // A readable stop wins over the buffered bytes, for receive and send alike.
    var byte: UInt8 = 1
    #expect(write(stop[1], &byte, 1) == 1)
    #expect(fake_gateway_data_recv(gateway.pointer, &buffer, 4, 5_000, stop[0]) == -ECANCELED)
    #expect(fake_gateway_data_send(gateway.pointer, buffer, 4, 5_000, stop[0]) == -ECANCELED)
    #expect(read(stop[0], &byte, 1) == 1)
    // A spent deadline wins over them too.
    #expect(fake_gateway_data_recv(gateway.pointer, &buffer, 4, 0, stop[0]) == -ETIMEDOUT)
    // With neither, the buffered rest of the frame is delivered.
    #expect(fake_gateway_data_recv(gateway.pointer, &buffer, 64, 1_000, stop[0]) == Int32(8 + packet.count - 4))
    // After a wait reports the client ready, stop and deadline are checked
    // again before the receive; a send that completes late or after the
    // stop fails. Each case is forced at its boundary by the test hook.
    dataPhaseHookStop = stop[1]
    defer { fake_gateway_test_reset(gateway.pointer); dataPhaseHookMode = 0 }
    fake_gateway_test_set_hook(gateway.pointer) { hooked, point in
        guard point == dataPhaseHookPoint else { return }
        switch dataPhaseHookMode {
        case 1: var byte: UInt8 = 1; _ = write(dataPhaseHookStop, &byte, 1)
        case 2: fake_gateway_test_advance_clock(hooked, 10_000)
        default: break
        }
    }
    func sendIntoTunnel() { _ = framed.withUnsafeBytes { write(runner.packets, $0.baseAddress, $0.count) } }
    for mode in [1, 2] {
        sendIntoTunnel()
        dataPhaseHookPoint = 1; dataPhaseHookMode = mode
        #expect(fake_gateway_data_recv(gateway.pointer, &buffer, 64, 5_000, stop[0]) == (mode == 1 ? -ECANCELED : -ETIMEDOUT))
        if mode == 1 { #expect(read(stop[0], &byte, 1) == 1) }
        dataPhaseHookMode = 0
        // Nothing was consumed: the frame is still whole.
        #expect(fake_gateway_data_recv(gateway.pointer, &buffer, 64, 5_000, stop[0]) == Int32(8 + packet.count))
    }
    let keepalive: [UInt8] = [0x53, 0x54, 0x46, 1, 0, 0, 7, 0]
    for mode in [1, 2] {
        dataPhaseHookPoint = 2; dataPhaseHookMode = mode
        #expect(fake_gateway_data_send(gateway.pointer, keepalive, UInt32(keepalive.count), 5_000, stop[0])
                == (mode == 1 ? -ECANCELED : -ETIMEDOUT))
        if mode == 1 { #expect(read(stop[0], &byte, 1) == 1) }
    }
    dataPhaseHookMode = 0
    #expect(fake_gateway_data_send(gateway.pointer, keepalive, UInt32(keepalive.count), 5_000, stop[0]) == 0)
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

@Test func socketClosureStopsAnEstablishedTunnel() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(); runner.start()
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    #expect(shutdown(runner.helper, SHUT_WR) == 0)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

@Test func fourthDNSServerSetsOverflowWithoutCrossingTheListCap() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let headers = defaultHeaders + "X-CSTP-DNS: 192.0.2.54\r\nX-CSTP-DNS: 192.0.2.55\r\nX-CSTP-DNS: 192.0.2.56\r\n"
    gateway.start(headers: headers); runner.start()
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up(let metadata) = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    #expect(metadata.dnsServers.count == 3)
    #expect(metadata.overflow == .dnsServers)
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

@Test func maximalTunnelMetadataFitsTheSenderStreamCap() throws {
    let ipv4 = try IPv4Assignment(address: IPAddressLiteral(rawValue: "198.51.100.255")!, netmask: IPAddressLiteral(rawValue: "255.255.255.255")!)
    let ipv6 = try IPv6Assignment(address: IPAddressLiteral(rawValue: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")!, prefixLength: 128)
    let label = String(repeating: "a", count: 63)
    let domain = DNSDomain(rawValue: [label, label, label, String(repeating: "b", count: 61)].joined(separator: "."))!
    let v4 = IPPrefix(rawValue: "198.51.100.255/32")!
    let v6 = IPPrefix(rawValue: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff/128")!
    let metadata = try EngineNetworkMetadata(
        ipv4: ipv4, ipv6: ipv6, mtu: 9000,
        dnsServers: [IPAddressLiteral(rawValue: "2001:db8:ffff:ffff:ffff:ffff:ffff:fffc")!, IPAddressLiteral(rawValue: "2001:db8:ffff:ffff:ffff:ffff:ffff:fffd")!, IPAddressLiteral(rawValue: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff")!],
        defaultDomain: domain, splitDNSDomains: Array(repeating: domain, count: 32),
        ipv4SplitInclude: Array(repeating: v4, count: 64), ipv4SplitExclude: Array(repeating: v4, count: 64),
        ipv6SplitInclude: Array(repeating: v6, count: 64), ipv6SplitExclude: Array(repeating: v6, count: 64),
        gatewayAddress: IPAddressLiteral(rawValue: "2001:db8:ffff:ffff:ffff:ffff:ffff:fffe")!, overflow: [.dnsServers, .routePrefixes, .searchDomains, .splitDNSDomains],
        // 32 bytes each: every name and every byte that the list may have.
        unusedSearchDomains: (0..<32).map { DNSDomain(rawValue: String(format: "s%02d", $0) + String(repeating: "c", count: 24) + ".test")! },
        moreUnusedSearchDomains: true
    )
    for event in [TunnelRunnerEvent.up(metadata), .metadata(metadata)] {
        let frame = try RunnerFrameCodec.encode(event)
        print("Maximal tunnel metadata sender frame: \(frame.count) bytes")
        #expect(frame.count <= RunnerStream.tunnelToHelper.maximumFrameBytes)
        #expect(frame.count <= 32_768)
        // Documentation-range addresses are one byte shorter than the global
        // canonical maxima (15 for IPv4, 39 for IPv6). Account for every host,
        // DNS server, gateway and prefix; false also needs one more byte than
        // true. This bounds the real worst case without non-documentation
        // addresses in the fixture. Domain and numeric fields are maximal.
        let ipv4Padding = (15 - ipv4.address.rawValue.utf8.count) * (1 + 2 * 64)
        let ipv6Padding = (39 - ipv6.address.rawValue.utf8.count) * (1 + 3 + 1 + 2 * 64)
        let upperBound = frame.count + ipv4Padding + ipv6Padding + 1
        print("Tunnel metadata sender upper bound: \(upperBound) bytes")
        #expect(upperBound <= RunnerStream.tunnelToHelper.maximumFrameBytes)
        let decoded = try frame.withUnsafeBytes { try RunnerFrameCodec.decodeTunnelEvent($0) }
        #expect(decoded == event)
    }
}

@Test func sameAddressReconnectReportsUpdatedMetadata() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startReconnect(headers: defaultHeaders.replacingOccurrences(of: "1400", with: "1450"))
    runner.start(); try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    #expect(try tunnelEvent(runner) == .reconnecting)
    guard case .metadata(let metadata) = try tunnelEvent(runner) else { Issue.record("expected reconnected metadata"); return }
    #expect(metadata.ipv4?.address.rawValue == "192.0.2.10")
    #expect(metadata.mtu == 1450)
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

@Test func changedAddressReconnectKeepsTheSpecificExitReason() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startReconnect(headers: defaultHeaders.replacingOccurrences(of: "192.0.2.10", with: "192.0.2.11"))
    runner.start(); try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    let first = try tunnelEvent(runner)
    let terminal = first == .reconnecting ? try tunnelEvent(runner) : first
    #expect(terminal == .exited(.ipChangedOnReconnect))
    if terminal != .exited(.ipChangedOnReconnect) {
        Issue.record("changed-address reconnect port=\(gateway.port), serverStage=\(fake_gateway_stage(gateway.pointer)); fixed transitions: \(runner.transitions())")
    }
    try runner.finish(); try gateway.finish()
}

@Test func reconnectRechecksThePinBeforeAnyCookieRequest() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startReconnect(rotateKey: true)
    runner.start(); try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    let first = try tunnelEvent(runner)
    let terminal = first == .reconnecting ? try tunnelEvent(runner) : first
    #expect(terminal == .exited(.pinMismatch))
    try runner.finish(); try gateway.finish()
}

/// PRD #118: a key swapped between the sign-in and the tunnel.
@Test func aKeySwappedBeforeTheTunnelGetsNoCookieAndNoClientCertificate() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let directory = TestFolders.run.appendingPathComponent("tunnel-identity-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let path = directory.appendingPathComponent("client.p12").path
    try #require(path.withCString { path in
        "fixture-passphrase".withCString { fake_gateway_require_identity(gateway.pointer, path, $0) }
    } == 0)
    let identity = path.withCString { open($0, O_RDONLY | O_CLOEXEC) }
    try #require(identity >= 0)
    defer { close(identity) }
    try #require(fake_gateway_rotate_server_key(gateway.pointer) >= 0)
    // The gateway counts any byte of a request as a failure.
    gateway.start(expectHandshakeFailure: true)
    runner.start(identityDescriptor: identity)
    try startTunnel(runner, gateway, certificatePassphrase: "fixture-passphrase")
    #expect(try tunnelEvent(runner) == .exited(.pinMismatch))
    try runner.finish()
    try gateway.finish()
    #expect(fake_gateway_client_certificate_seen(gateway.pointer) == 0)
}

@Test(arguments: [false, true]) func tunnelClientIdentityIsReadThroughTheOpenDescriptor(wrongPassphrase: Bool) throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let directory = TestFolders.run.appendingPathComponent("tunnel-identity-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let path = directory.appendingPathComponent("client.p12").path
    try #require(path.withCString { path in
        "fixture-passphrase".withCString { fake_gateway_require_identity(gateway.pointer, path, $0) }
    } == 0)
    let identity = path.withCString { open($0, O_RDONLY | O_CLOEXEC) }
    try #require(identity >= 0)
    defer { close(identity) }
    // Only the descriptor survives. No named path can be opened by the runner.
    try FileManager.default.removeItem(atPath: path)
    gateway.start(expectHandshakeFailure: wrongPassphrase); runner.start(identityDescriptor: identity)
    try startTunnel(runner, gateway, certificatePassphrase: wrongPassphrase ? "wrong-fixture-passphrase" : "fixture-passphrase")
    if wrongPassphrase {
        let terminal = try tunnelEvent(runner)
        #expect(terminal == .exited(.sessionRejected))
        if terminal != .exited(.sessionRejected) {
            Issue.record("wrong-passphrase tunnel port=\(gateway.port), serverStage=\(fake_gateway_stage(gateway.pointer)); fixed transitions: \(runner.transitions())")
        }
        #expect(fake_gateway_client_authenticated(gateway.pointer) == 0)
        try runner.finish(); try gateway.finish()
        return
    }
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    #expect(fake_gateway_client_authenticated(gateway.pointer) == 1)
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

@Test func invalidIdentityDescriptorFailsBeforeContactingTheGateway() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    try #require(fake_gateway_monitor_start(gateway.pointer) == 0)
    runner.start(identityDescriptor: -1)
    try startTunnel(runner, gateway, certificatePassphrase: "fixture-passphrase")
    let terminal: TunnelRunnerEvent
    do { terminal = try tunnelEvent(runner) }
    catch {
        Issue.record("invalid-identity receive error \(error); fixed transitions: \(runner.transitions())")
        throw error
    }
    #expect(terminal == .exited(.identityFileFailed))
    try runner.finish()
    try #require(fake_gateway_monitor_stop(gateway.pointer) == 0)
    #expect(fake_gateway_connections(gateway.pointer) == 0)
}

@Test(.enabled(if: ProcessInfo.processInfo.environment["ZEOVPN_PREFLIGHT_STRESS"] == "1"), .timeLimit(.minutes(10)))
func stressImmediateIdentityPreflightAndWatcherJoin() async {
    var failures = 0
    for batch in 0..<625 {
        await withTaskGroup(of: Bool.self) { group in
            for iteration in (batch * 8)..<(batch * 8 + 8) {
                group.addTask {
                    var tracedRunner: TunnelRunnerFixture?
                    do {
                        let runner = try TunnelRunnerFixture()
                        tracedRunner = runner
                        defer { withExtendedLifetime(runner) {} }
                        var passphrase = try SecretBytesBuilder(capacity: 1)
                        try passphrase.append(UInt8(ascii: "p"))
                        let start = try TunnelStartCommand(
                            engineProtocol: .anyConnect, connectURL: EngineConnectURL(rawValue: "https://vpn.example.com/")!,
                            gatewayAddress: IPAddressLiteral(rawValue: "192.0.2.1")!,
                            serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
                            cookie: tunnelCookie(), certificatePassphrase: passphrase.finish()
                        )
                        let frame = try RunnerFrameCodec.encode(TunnelRunnerCommand.tunnelStart(start))
                        try RunnerFrameIO.writeFrame(frame, to: runner.helper, stream: .helperToTunnel)
                        runner.start(identityDescriptor: -1)
                        let event = try tunnelEvent(runner)
                        try runner.finish()
                        return event == .exited(.identityFileFailed)
                    } catch {
                        Issue.record("identity preflight iteration \(iteration): \(error); fixed transitions: \(tracedRunner?.transitions() ?? "not-started")")
                        return false
                    }
                }
            }
            for await passed in group { if !passed { failures += 1 } }
        }
    }
    print("Identity preflight stress: \(failures)/5000 failures")
    #expect(failures == 0)
}

@Test func invalidTunnelDescriptorFailsBeforeContactingTheGateway() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    try #require(fake_gateway_monitor_start(gateway.pointer) == 0)
    runner.start(tunnelDescriptor: -1)
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish()
    try #require(fake_gateway_monitor_stop(gateway.pointer) == 0)
    #expect(fake_gateway_connections(gateway.pointer) == 0)
}

@Test func secondTunnelStartUsesTheProtocolCrashPath() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(); runner.start()
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    try startTunnel(runner, gateway)
    try runner.finish(expected: 70)
    #expect(throws: RunnerProtocolError.endOfStream) { try tunnelEvent(runner) }
    try gateway.finish()
}

@Test func realCSTPMapsIPv6AndBoundsEveryPushedList() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    var headers = defaultHeaders + "X-CSTP-Address-IP6: 2001:db8::10/64\r\n"
    for _ in 0..<65 {
        headers += "X-CSTP-Split-Include: 198.51.100.0/24\r\nX-CSTP-Split-Include: 2001:db8:1::/64\r\n"
        headers += "X-CSTP-Split-Exclude: 203.0.113.0/24\r\nX-CSTP-Split-Exclude: 2001:db8:2::/64\r\n"
    }
    for _ in 0..<33 { headers += "X-CSTP-Split-DNS: extra.example.com\r\n" }
    gateway.start(headers: headers); runner.start()
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up(let metadata) = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    #expect(metadata.ipv6?.address.rawValue == "2001:db8::10")
    #expect(metadata.ipv6?.prefixLength == 64)
    #expect(metadata.ipv4SplitInclude.count == 64)
    #expect(metadata.ipv4SplitExclude.count == 64)
    #expect(metadata.ipv6SplitInclude.count == 64)
    #expect(metadata.ipv6SplitExclude.count == 64)
    #expect(metadata.splitDNSDomains.count == 32)
    #expect(metadata.overflow == [.routePrefixes, .splitDNSDomains])
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

@Test func pushedGatewayMustEqualThePinnedPeer() throws {
    var info = oc_ip_info()
    let gateway = IPAddressLiteral(rawValue: "203.0.113.1")!
    try "192.0.2.10".withCString { host in
        try "255.255.255.0".withCString { mask in
            try "203.0.113.2".withCString { reported in
                info.addr = host
                info.netmask = mask
                info.gateway_addr = UnsafeMutablePointer(mutating: reported)
                info.mtu = 1400
                #expect(throws: EngineNetworkMetadataError.addressEqualsGateway) {
                    try NetworkMetadataMapper.copy(info, gateway: gateway)
                }
                try gateway.rawValue.withCString { matched in
                    info.gateway_addr = UnsafeMutablePointer(mutating: matched)
                    let metadata = try NetworkMetadataMapper.copy(info, gateway: gateway)
                    #expect(metadata.gatewayAddress == gateway)
                }
            }
        }
    }
}

/// C lists for direct mapper calls; every string and node is freed by `free`.
private final class PushedLists {
    private var strings: [UnsafeMutablePointer<CChar>] = []
    private var splits: [UnsafeMutablePointer<oc_split_include>] = []
    private var options: [UnsafeMutablePointer<oc_vpn_option>] = []

    func string(_ value: String) -> UnsafeMutablePointer<CChar> {
        let pointer = strdup(value)!
        strings.append(pointer)
        return pointer
    }

    func split(_ routes: [String]) -> UnsafeMutablePointer<oc_split_include>? {
        var head: UnsafeMutablePointer<oc_split_include>?
        for route in routes.reversed() {
            let node = UnsafeMutablePointer<oc_split_include>.allocate(capacity: 1)
            node.initialize(to: oc_split_include(route: UnsafePointer(string(route)), next: head))
            splits.append(node)
            head = node
        }
        return head
    }

    func options(_ names: [String]) -> UnsafePointer<oc_vpn_option>? {
        var head: UnsafeMutablePointer<oc_vpn_option>?
        for name in names.reversed() {
            let node = UnsafeMutablePointer<oc_vpn_option>.allocate(capacity: 1)
            node.initialize(to: oc_vpn_option(option: string(name), value: string("x"), next: head))
            options.append(node)
            head = node
        }
        return head.map { UnsafePointer($0) }
    }

    deinit {
        splits.forEach { $0.deallocate() }
        options.forEach { $0.deallocate() }
        strings.forEach { free($0) }
    }
}

/// Maps pushed IPv4 settings directly, with the given lists and options.
private func mapPushed(
    _ lists: PushedLists, domain: String? = nil, splitDNS: [String] = [], includes: [String] = [], excludes: [String] = [],
    options: [String] = [], engineProtocol: OpenConnectProtocol = .anyConnect
) throws -> EngineNetworkMetadata {
    var info = oc_ip_info()
    info.addr = UnsafePointer(lists.string("192.0.2.10"))
    info.netmask = UnsafePointer(lists.string("255.255.255.0"))
    info.mtu = 1400
    info.domain = domain.map { UnsafePointer(lists.string($0)) }
    info.split_dns = lists.split(splitDNS)
    info.split_includes = lists.split(includes)
    info.split_excludes = lists.split(excludes)
    return try NetworkMetadataMapper.copy(info, gateway: IPAddressLiteral(rawValue: "203.0.113.1")!,
                                          options: lists.options(options), engineProtocol: engineProtocol)
}

/// Direct calls, for what a server of the tests cannot send.
@Test func anOfferNeedsAllHeadersToBeSeen() throws {
    let lists = PushedLists(), include = "X-CSTP-Split-Include", exclude = "X-CSTP-Split-Exclude"
    #expect(try mapPushed(lists).allTrafficIPv4 == .unclear)
    #expect(try mapPushed(lists, options: ["X-CSTP-Version"]).allTrafficIPv4 == .byProtocol)
    #expect(try mapPushed(lists, options: ["X-CSTP-Version"]).allTrafficIPv6 == .none)
    #expect(try mapPushed(lists, options: ["X-CSTP-Split-Tunnel"]).allTrafficIPv4 == .unclear)
    #expect(try mapPushed(lists, excludes: ["203.0.113.0/24"], options: ["X-CSTP-Split-DNS", exclude]).allTrafficIPv4 == .byProtocol)
    // The library skipped an entry, but its header is there.
    #expect(try mapPushed(lists, options: [include]).allTrafficIPv4 == .unclear)
    #expect(try mapPushed(lists, options: [exclude]).allTrafficIPv4 == .unclear)
    #expect(try mapPushed(lists, includes: ["0.0.0.0/0"], options: [include]).allTrafficIPv4 == .explicit)
    #expect(try mapPushed(lists, includes: ["0.0.0.0/0"], options: [include, include]).allTrafficIPv4 == .unclear)
    #expect(try mapPushed(lists, includes: ["0.0.0.0/0"], options: [include, exclude]).allTrafficIPv4 == .unclear)
    #expect(try mapPushed(lists, includes: ["0.0.0.0/0"], options: [include], engineProtocol: .globalProtect).allTrafficIPv4 == .unclear)
    let many = [include] + [String](repeating: "X-CSTP-Other", count: 1_023)
    #expect(try mapPushed(lists, includes: ["0.0.0.0/0"], options: many).allTrafficIPv4 == .explicit)
    #expect(try mapPushed(lists, includes: ["0.0.0.0/0"], options: many + ["X-CSTP-Other"]).allTrafficIPv4 == .unclear)
}

@Test func overflowNamesOnlyTheKindThatWasTruncated() throws {
    let lists = PushedLists()
    let routes = (includes: ["198.51.100.0/24"], excludes: ["198.51.100.128/25"])
    // GlobalProtect gateways routinely push several search suffixes: only
    // the search-domain kind is set, and the routes stay complete.
    let suffixes = try mapPushed(lists, domain: "example.com vpn.example.com", includes: routes.includes,
                                 excludes: routes.excludes, engineProtocol: .globalProtect)
    #expect(suffixes.overflow == .searchDomains)
    #expect(suffixes.unusedSearchDomains.map(\.rawValue) == ["vpn.example.com"] && !suffixes.moreUnusedSearchDomains)
    // In the gateway's order, each once, without the first and the split names.
    let repeated = try mapPushed(lists, domain: "example.com z.example a.example example.com z.example split.example", splitDNS: ["split.example"],
                                 engineProtocol: .globalProtect)
    #expect(repeated.unusedSearchDomains.map(\.rawValue) == ["z.example", "a.example"])
    let many = (0..<34).map { "n\($0).example" }
    let full = try mapPushed(lists, domain: many.prefix(33).joined(separator: " "), engineProtocol: .globalProtect)
    #expect(full.unusedSearchDomains.map(\.rawValue) == Array(many[1...32]) && !full.moreUnusedSearchDomains)
    let over = try mapPushed(lists, domain: many.joined(separator: " "), engineProtocol: .globalProtect)
    #expect(over.unusedSearchDomains.map(\.rawValue) == Array(many[1...32]) && over.moreUnusedSearchDomains)
    // Long names fill the list by their bytes. A later short one still has room.
    let label = String(repeating: "c", count: 63)
    let long = (0..<6).map { "l\($0).\(label).\(label).\(label).example" }
    #expect(long.allSatisfy { $0.utf8.count == 202 })
    let heavy = try mapPushed(lists, domain: (["example.com"] + long + ["z.example"]).joined(separator: " "), engineProtocol: .globalProtect)
    #expect(heavy.unusedSearchDomains.map(\.rawValue) == Array(long.prefix(5)) + ["z.example"] && heavy.moreUnusedSearchDomains)
    // Sent twice, or as a split name too: nothing is left out.
    for (domain, split) in [("example.com example.com", []), ("example.com split.example", ["split.example"])] as [(String, [String])] {
        let whole = try mapPushed(lists, domain: domain, splitDNS: split, engineProtocol: .globalProtect)
        #expect(whole.overflow.isEmpty && whole.unusedSearchDomains.isEmpty && whole.defaultDomain?.rawValue == "example.com")
    }
    // An invalid one still ends the connect.
    #expect(throws: EngineNetworkMetadataError.self) { try mapPushed(lists, domain: "example.com bad_name!", engineProtocol: .globalProtect) }
    #expect(suffixes.ipv4SplitInclude.count == 1 && suffixes.ipv4SplitExclude.count == 1)
    // The option scan counts only DNS headers: its bound is a DNS kind.
    let scan = try mapPushed(lists, includes: routes.includes, excludes: routes.excludes,
                             options: Array(repeating: "X-CSTP-MTU", count: 1_025))
    #expect(scan.overflow == .dnsServers)
    let dns = try mapPushed(lists, options: Array(repeating: "X-CSTP-DNS", count: 4))
    #expect(dns.overflow == .dnsServers)
    let domains = try mapPushed(lists, splitDNS: (0..<33).map { "d\($0).example.com" })
    #expect(domains.overflow == .splitDNSDomains)
    // A truncated exclude list alone marks the routes incomplete.
    let excludes = try mapPushed(lists, includes: routes.includes, excludes: (0..<65).map { "198.51.100.\($0)/32" })
    #expect(excludes.overflow == .routePrefixes)
    #expect(excludes.ipv4SplitExclude.count == EngineNetworkMetadata.maximumPrefixesPerList)
    let complete = try mapPushed(lists, domain: "example.com", includes: routes.includes, excludes: routes.excludes,
                                 options: ["X-CSTP-DNS"], engineProtocol: .globalProtect)
    #expect(complete.overflow.isEmpty)
}

@Test func reconnectSenderAllowsSixteenCyclesAndCrashesBeforeSeventeen() throws {
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let control = try AuthControl(descriptor: runner.runner)
    let command = try TunnelStartCommand(
        engineProtocol: .anyConnect, connectURL: EngineConnectURL(rawValue: "https://vpn.example.com/")!,
        gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.1")!,
        serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
        cookie: tunnelCookie(), certificatePassphrase: nil
    )
    let context = try TunnelLibraryContext(command, control: control, tunnelDescriptor: runner.tunnel)
    let now = ContinuousClock.now
    for _ in 0..<16 {
        try context.beginReconnect(now: now)
        #expect(try tunnelEvent(runner) == .reconnecting)
        // Repeated progress in the same cycle emits no second frame.
        try context.beginReconnect(now: now)
        context.reconnecting = false
    }
    #expect(throws: RunnerProtocolError.limitExceeded) { try context.beginReconnect(now: now) }
    #expect(control.protocolViolated)
}

/// GlobalProtect opens HTTPS sessions for periodic HIP checks, so only an
/// AnyConnect tunnel treats a new TLS negotiation as a reconnect start.
@Test(arguments: [OpenConnectProtocol.anyConnect, .globalProtect])
func tlsNegotiationStartsAReconnectOnlyForAnyConnect(engineProtocol: OpenConnectProtocol) throws {
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let control = try AuthControl(descriptor: runner.runner)
    let command = try TunnelStartCommand(
        engineProtocol: engineProtocol, connectURL: EngineConnectURL(rawValue: "https://vpn.example.com/")!,
        gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.1")!,
        serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
        cookie: tunnelCookie(), certificatePassphrase: nil
    )
    let context = try TunnelLibraryContext(command, control: control, tunnelDescriptor: runner.tunnel)
    context.applied = try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: IPAddressLiteral(rawValue: "192.0.2.10")!, netmask: IPAddressLiteral(rawValue: "255.255.255.0")!),
        ipv6: nil, mtu: 1400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
        ipv4SplitInclude: [], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
        gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.1")!, overflow: []
    )
    context.progress(Int32(COPENCONNECT_TLS_NEGOTIATION.rawValue))
    #expect(context.reconnecting == (engineProtocol == .anyConnect))
    if engineProtocol == .anyConnect { #expect(try tunnelEvent(runner) == .reconnecting) }
    // The classified connect message still starts a reconnect for both.
    context.reconnecting = false
    context.progress(Int32(COPENCONNECT_RECONNECTING.rawValue))
    #expect(context.reconnecting)
    #expect(try tunnelEvent(runner) == .reconnecting)
    #expect(!control.protocolViolated)
}

@Test func reconnectSenderExpiresCyclesAtTheSixHundredSecondBoundary() throws {
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let control = try AuthControl(descriptor: runner.runner)
    let command = try TunnelStartCommand(
        engineProtocol: .anyConnect, connectURL: EngineConnectURL(rawValue: "https://vpn.example.com/")!,
        gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.1")!,
        serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
        cookie: tunnelCookie(), certificatePassphrase: nil
    )
    let context = try TunnelLibraryContext(command, control: control, tunnelDescriptor: runner.tunnel)
    let now = ContinuousClock.now
    for _ in 0..<16 {
        try context.beginReconnect(now: now)
        #expect(try tunnelEvent(runner) == .reconnecting)
        context.reconnecting = false
    }
    try context.beginReconnect(now: now.advanced(by: .seconds(600)))
    #expect(try tunnelEvent(runner) == .reconnecting)
    #expect(!control.protocolViolated)
}

@Test func stopInterruptsANeverAnsweringReconnectHandshake() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startReconnect(holdHandshake: true)
    runner.start(); try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    try gateway.waitForReconnect()
    let started = ContinuousClock.now
    try stopTunnel(runner)
    let first = try tunnelEvent(runner)
    let terminal = first == .reconnecting ? try tunnelEvent(runner) : first
    #expect(terminal == .exited(.engineExited))
    try runner.finish()
    #expect(started.duration(to: .now) < .seconds(2))
    try gateway.finish()
}

/// A reconnect to the cached peer address prints no connect message, so the
/// TLS negotiation message is what reports it while the gateway holds the
/// CSTP response.
@Test func aReconnectHeldAfterTheRequestIsReportedBeforeTheResponse() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startReconnect(holdResponse: true)
    runner.start(); try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    try gateway.waitForReconnect()
    #expect(try tunnelEvent(runner) == .reconnecting)
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

@Test func realGlobalProtectTunnelUsesTheSameExternalDescriptorAndMetadataContract() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(); runner.start()
    try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up(let metadata) = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    #expect(metadata.ipv4?.address.rawValue == "192.0.2.10")
    #expect(metadata.dnsServers.map(\.rawValue) == ["192.0.2.53"])
    #expect(metadata.defaultDomain?.rawValue == "example.com")
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

/// With ESP keys on offer the library waits for ESP before it opens the HTTPS
/// tunnel; without ESP it opens the tunnel at once.
@Test(arguments: [true, false]) func globalProtectTLSOnlyIgnoresOfferedESPKeys(tlsOnly: Bool) throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(offersESP: true)
    let started = ContinuousClock.now
    runner.start(globalProtectTLSOnly: tlsOnly)
    try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    try gateway.waitResponded()
    let waited = started.duration(to: .now)
    #expect(tlsOnly ? waited < .seconds(4) : waited >= .seconds(4), "waited \(waited)")
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

/// The gateway accepts the tunnel request of a reconnect and never answers:
/// after the limit the runner leaves that connection and signs in to a new
/// one with the cookie it has. The tunnel stays, without a second `up`.
@Test func aSilentGlobalProtectReconnectIsRescuedWithTheSameCookie() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(reconnect: .silentThenAnswered)
    runner.start(globalProtectTLSOnly: true, stallLimit: .seconds(2))
    try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    #expect(try tunnelEvent(runner) == .reconnecting)
    try gateway.waitForReconnect()
    guard case .metadata = try tunnelEvent(runner) else { Issue.record("expected metadata; \(runner.transitions())"); return }
    // Longer than both limits: a rescued tunnel is a normal one again.
    Thread.sleep(forTimeInterval: 5)
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

/// The helper asks because nothing arrives any more: the gateway did not
/// close anything. The tunnel makes a new connection with the cookie it has,
/// and a stop still ends it.
@Test func aReconnectAskedForByTheHelperMakesANewConnection() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(reconnect: .answered)
    runner.start(globalProtectTLSOnly: true)
    try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    try send(.reconnect(deadline: .max), to: runner)
    // The runner says that this reconnect is the one asked for.
    #expect(try tunnelEvent(runner) == .requestedReconnect(deadline: .max))
    #expect(try tunnelEvent(runner) == .reconnecting)
    // Only now does the gateway leave the first connection and take another.
    gateway.triggerReconnect()
    try gateway.waitForReconnect()
    guard case .metadata = try tunnelEvent(runner) else { Issue.record("expected metadata; \(runner.transitions())"); return }
    #expect(runner.transitions().contains("pauseWrite=0"))
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

/// Another server key at the rescue's connection gets no cookie, as in
/// every reconnect.
@Test func aSecondSilenceARefusedCookieOrAnotherKeyEndsTheRescue() throws {
    for (reconnect, expected) in [(TunnelGateway.GlobalProtectReconnect.silentTwice, TunnelExitCode.gatewayUnreachable), (.silentThenRejected, .sessionRejected),
                                  (.silentThenRekeyed, .pinMismatch)] {
        let gateway = try TunnelGateway()
        defer { withExtendedLifetime(gateway) {} }
        let runner = try TunnelRunnerFixture()
        defer { withExtendedLifetime(runner) {} }
        gateway.startGlobalProtect(reconnect: reconnect)
        runner.start(globalProtectTLSOnly: true, stallLimit: .seconds(2))
        try startTunnel(runner, gateway, engineProtocol: .globalProtect)
        #expect(try tunnelEvent(runner) == .tlsConnected)
        guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
        let started = ContinuousClock.now
        gateway.triggerReconnect()
        #expect(try tunnelEvent(runner) == .reconnecting)
        #expect(try tunnelEvent(runner) == .exited(expected), "\(reconnect): \(runner.transitions())")
        let took = started.duration(to: .now)
        #expect(took >= .seconds(reconnect == .silentTwice ? 4 : 2) && took < .seconds(12), "took \(took)")
        try runner.finish(); try gateway.finish()
    }
}

@Test func stopDuringTheRescueEndsAtOnce() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(reconnect: .silentTwice)
    runner.start(globalProtectTLSOnly: true, stallLimit: .seconds(3))
    try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    #expect(try tunnelEvent(runner) == .reconnecting)
    Thread.sleep(forTimeInterval: 4)
    #expect(runner.transitions().contains("pauseWrite=0"))
    let started = ContinuousClock.now
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish()
    #expect(started.duration(to: .now) < .seconds(2))
    try gateway.finish()
}

/// The stop arrives after the paused loop returned and before it would run
/// again: it does not run again.
@Test func aStopBetweenTheTwoLoopsKeepsTheSecondOneFromStarting() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let cancelled = DispatchSemaphore(value: 0), returns = DispatchSemaphore(value: 0)
    runner.onTrace = { [unowned runner] label in
        if label == "watcher.endInput" { cancelled.signal() }
        guard label.hasPrefix("tunnel.mainloop.return=") else { return }
        returns.signal()
        guard label == "tunnel.mainloop.return=0" else { return }
        do { try stopTunnel(runner) } catch { Issue.record("stop: \(error)") }
        #expect(cancelled.wait(timeout: .now() + 10) == .success)
    }
    gateway.startGlobalProtect(reconnect: .silentTunnel)
    runner.start(globalProtectTLSOnly: true, stallLimit: .seconds(2))
    try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    #expect(try tunnelEvent(runner) == .reconnecting)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
    #expect(returns.wait(timeout: .now()) == .success && returns.wait(timeout: .now()) == .timedOut, "\(runner.transitions())")
}

/// A read error that AnyConnect prints can be its DTLS session's while the
/// TLS tunnel works: it neither reports a reconnect nor starts the limit.
/// None of the messages around a DTLS reconnect is classified as one.
@Test func anAnyConnectDatagramFailureStartsNoLimit() throws {
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let control = try AuthControl(descriptor: runner.runner)
    let command = try TunnelStartCommand(
        engineProtocol: .anyConnect, connectURL: EngineConnectURL(rawValue: "https://vpn.example.com/")!,
        gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.1")!,
        serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
        cookie: tunnelCookie(), certificatePassphrase: nil
    )
    let context = try TunnelLibraryContext(command, control: control, tunnelDescriptor: runner.tunnel)
    context.applied = try EngineNetworkMetadata(
        ipv4: IPv4Assignment(address: IPAddressLiteral(rawValue: "192.0.2.10")!, netmask: IPAddressLiteral(rawValue: "255.255.255.0")!),
        ipv6: nil, mtu: 1400, dnsServers: [], defaultDomain: nil, splitDNSDomains: [],
        ipv4SplitInclude: [], ipv4SplitExclude: [], ipv6SplitInclude: [], ipv6SplitExclude: [],
        gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.1")!, overflow: []
    )
    let expired = DispatchSemaphore(value: 0)
    let watchdog = StallWatchdog(limit: .milliseconds(100), interrupt: { expired.signal() }, abandon: {})
    context.watchdog = watchdog
    context.progress(Int32(COPENCONNECT_RECONNECT_DUE.rawValue))
    for format in ["DTLS Dead Peer Detection detected dead peer!\n", "DTLS Rehandshake failed; reconnecting.\n", "DTLS rekey due\n", "Attempt new DTLS connection\n"] {
        #expect(copenconnect_classify_format(format) == Int32(COPENCONNECT_UNCLASSIFIED.rawValue))
    }
    #expect(expired.wait(timeout: .now() + 0.5) == .timedOut && !context.reconnecting && !watchdog.expired)
    // The control: a real HTTPS reconnect does start it.
    context.progress(Int32(COPENCONNECT_TLS_NEGOTIATION.rawValue))
    #expect(expired.wait(timeout: .now() + 10) == .success)
    watchdog.finish()
}

/// A pause that a confirmed session still consumes: the reconnect it causes
/// is reported and limited, although the library announces nothing. One that
/// the helper asked for is told apart first, and has its own rescue.
@Test(arguments: [false, true]) func aPauseConsumedAfterTheConfirmationReportsAndLimitsTheReconnect(isRequested: Bool) throws {
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let control = try AuthControl(descriptor: runner.runner)
    let command = try TunnelStartCommand(
        engineProtocol: .globalProtect, connectURL: EngineConnectURL(rawValue: "https://vpn.example.com/")!,
        gatewayAddress: IPAddressLiteral(rawValue: "203.0.113.1")!,
        serverPin: ServerPin(rawValue: "pin-sha256:" + String(repeating: "A", count: 43) + "=")!,
        cookie: tunnelCookie(), certificatePassphrase: nil
    )
    let context = try TunnelLibraryContext(command, control: control, tunnelDescriptor: runner.tunnel)
    let expired = DispatchSemaphore(value: 0), rescued = DispatchSemaphore(value: 0)
    let watchdog = StallWatchdog(limit: .milliseconds(200), rescue: { _ in rescued.signal() }, interrupt: { expired.signal() }, abandon: {})
    context.watchdog = watchdog
    context.resume(after: isRequested ? .requested(deadline: 17) : .stalled)
    #expect(context.reconnecting)
    if isRequested { #expect(try tunnelEvent(runner) == .requestedReconnect(deadline: 17)) }
    #expect(try tunnelEvent(runner) == .reconnecting)
    #expect(expired.wait(timeout: .now() + 10) == .success)
    #expect(rescued.wait(timeout: .now() + (isRequested ? 10 : 0)) == (isRequested ? .success : .timedOut))
    watchdog.finish()
}

/// The helper asks, and the gateway does not answer the new connection: it is
/// tried once more with the same cookie. Only a second silence ends the VPN,
/// after both limits.
@Test(arguments: [OpenConnectProtocol.globalProtect, .anyConnect], [true, false])
func aSilentReconnectAskedForByTheHelperHasItsOwnRescue(engineProtocol: OpenConnectProtocol, answers: Bool) throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    if engineProtocol == .globalProtect {
        gateway.startGlobalProtect(reconnect: answers ? .silentThenAnswered : .silentTwice)
        runner.start(globalProtectTLSOnly: true, stallLimit: .seconds(2))
    } else {
        gateway.startReconnect(holdResponse: true, answersRescue: answers)
        runner.start(stallLimit: .seconds(2))
    }
    try startTunnel(runner, gateway, engineProtocol: engineProtocol)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    let started = ContinuousClock.now
    try send(.reconnect(deadline: .max), to: runner)
    #expect(try tunnelEvent(runner) == .requestedReconnect(deadline: .max))
    #expect(try tunnelEvent(runner) == .reconnecting)
    // Only now does the gateway leave the first connection and take another.
    gateway.triggerReconnect()
    if answers {
        guard case .metadata = try tunnelEvent(runner) else { Issue.record("expected metadata; \(runner.transitions())"); return }
        #expect(started.duration(to: .now) >= .seconds(2))
        // Longer than both limits: a rescued tunnel is a normal one again.
        Thread.sleep(forTimeInterval: 5)
        try stopTunnel(runner)
        #expect(try tunnelEvent(runner) == .exited(.engineExited))
    } else {
        #expect(try tunnelEvent(runner) == .exited(.gatewayUnreachable), "\(runner.transitions())")
        let took = started.duration(to: .now)
        #expect(took >= .seconds(4) && took < .seconds(12), "took \(took)")
    }
    try runner.finish(); try gateway.finish()
}

@Test func aSilentAnyConnectReconnectIsRescuedWithTheSameCookieAndASecondSilenceEndsIt() throws {
    for answers in [true, false] {
        let gateway = try TunnelGateway()
        defer { withExtendedLifetime(gateway) {} }
        let runner = try TunnelRunnerFixture()
        defer { withExtendedLifetime(runner) {} }
        gateway.startReconnect(holdResponse: true, answersRescue: answers)
        runner.start(stallLimit: .seconds(2)); try startTunnel(runner, gateway)
        #expect(try tunnelEvent(runner) == .tlsConnected)
        guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
        gateway.triggerReconnect()
        #expect(try tunnelEvent(runner) == .reconnecting)
        if answers {
            guard case .metadata = try tunnelEvent(runner) else { Issue.record("expected metadata; \(runner.transitions())"); return }
            try stopTunnel(runner)
            #expect(try tunnelEvent(runner) == .exited(.engineExited))
        } else {
            #expect(try tunnelEvent(runner) == .exited(.gatewayUnreachable), "\(runner.transitions())")
        }
        try runner.finish(); try gateway.finish()
    }
}

/// Without an answer to the rescue either, the session ends.
@Test func aSilentGlobalProtectReconnectEndsAtTheStallLimit() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(reconnect: .silentTunnel)
    runner.start(globalProtectTLSOnly: true, stallLimit: .seconds(2))
    try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    #expect(try tunnelEvent(runner) == .reconnecting)
    try gateway.waitForReconnect()
    #expect(try tunnelEvent(runner) == .exited(.gatewayUnreachable))
    try runner.finish(); try gateway.finish()
}

@Test func stopInterruptsASilentGlobalProtectReconnect() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(reconnect: .silentTunnel)
    runner.start(globalProtectTLSOnly: true)
    try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    #expect(try tunnelEvent(runner) == .reconnecting)
    try gateway.waitForReconnect()
    let started = ContinuousClock.now
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish()
    #expect(started.duration(to: .now) < .seconds(2))
    try gateway.finish()
}

/// Every connect is refused, so the library keeps retrying: the retries do not
/// extend the limit, which is shorter than the library's own.
@Test(arguments: [false, true]) func refusedGlobalProtectRetriesDoNotExtendTheStallLimit(unusable: Bool) throws {
    let gateway = try TunnelGateway(refusalLease: true)
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(reconnect: .refused)
    runner.start(unusableRoute: unusable, globalProtectTLSOnly: true, stallLimit: .seconds(4))
    try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    #expect(try tunnelEvent(runner) == .reconnecting)
    let started = ContinuousClock.now
    #expect(try tunnelEvent(runner) == .exited(unusable ? .gatewayRouteUnusable : .gatewayUnreachable))
    let took = started.duration(to: .now)
    // The limit runs twice: once before the rescue, once after it.
    #expect(took > .seconds(7) && took < .seconds(14), "took \(took)")
    try runner.finish(); try gateway.finish()
}

/// An answered reconnect, then a quiet tunnel for longer than the limit.
@Test func anAnsweredGlobalProtectReconnectOutlivesTheStallLimit() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(reconnect: .answered)
    runner.start(globalProtectTLSOnly: true, stallLimit: .seconds(2))
    try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    #expect(try tunnelEvent(runner) == .reconnecting)
    guard case .metadata = try tunnelEvent(runner) else { Issue.record("expected metadata"); return }
    Thread.sleep(forTimeInterval: 4)
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

@Test func globalProtectKeepsFirstSearchSuffixAndMarksTheOthersAsOverflow() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(suffixes: ["example.com", "vpn.example.com", "extra.example.com"])
    runner.start(); try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up(let metadata) = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    #expect(metadata.defaultDomain?.rawValue == "example.com")
    #expect(metadata.splitDNSDomains.isEmpty)
    #expect(metadata.overflow == .searchDomains)
    #expect(metadata.unusedSearchDomains.map(\.rawValue) == ["vpn.example.com", "extra.example.com"])
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

@Test func globalProtectRejectsAMalformedExtraSearchSuffix() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(suffixes: ["example.com", "invalid_domain.example.com"])
    runner.start(); try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    #expect(try tunnelEvent(runner) == .exited(.invalidMetadata))
    try runner.finish(); try gateway.finish()
}

@Test func globalProtectRejectedConfigCookieIsSessionRejected() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(rejectedCookie: true)
    runner.start(); try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .exited(.sessionRejected))
    try runner.finish(); try gateway.finish()
}

@Test(arguments: [false, true]) func tunnelConnectionFailureRunsTheRouteProbe(unusable: Bool) throws {
    let gateway = try TunnelGateway(refusalLease: true)
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    try #require(fake_gateway_stop_listening(gateway.pointer) == 0)
    runner.start(unusableRoute: unusable)
    try startTunnel(runner, gateway)
    let terminal = try tunnelEvent(runner)
    #expect(terminal == .exited(unusable ? .gatewayRouteUnusable : .gatewayUnreachable))
    try runner.finish()
}

@Test(arguments: [false, true]) func exhaustedReconnectRunsTheRouteProbe(unusable: Bool) throws {
    let gateway = try TunnelGateway(refusalLease: true)
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startReconnect(refuseReconnect: true)
    runner.start(unusableRoute: unusable, reconnectTimeout: 1)
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    gateway.triggerReconnect()
    #expect(try tunnelEvent(runner) == .reconnecting)
    let terminal = try tunnelEvent(runner)
    #expect(terminal == .exited(unusable ? .gatewayRouteUnusable : .gatewayUnreachable))
    try runner.finish(); try gateway.finish()
}

@Test func realTunnelPublicFieldsExcludeItsHeldSecretsThroughReconnectAndExit() throws {
    let markers = ["COOKIE_SENTINEL", "PASSPHRASE_SENTINEL", "PASSWORD_SENTINEL", "ANSWER_SENTINEL", "HIDDEN_SENTINEL", "USERNAME_SENTINEL", "CERTIFICATE_DATA_SENTINEL"]
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    let directory = TestFolders.run.appendingPathComponent("tunnel-sentinels-" + UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let path = directory.appendingPathComponent("client.p12").path
    try #require(path.withCString { path in markers[1].withCString { fake_gateway_require_identity(gateway.pointer, path, $0) } } == 0)
    let identity = path.withCString { open($0, O_RDONLY | O_CLOEXEC) }
    try #require(identity >= 0)
    defer { close(identity) }
    gateway.startReconnect(headers: defaultHeaders.replacingOccurrences(of: "1400", with: "1450"), expectedCookie: markers[0])
    runner.start(identityDescriptor: identity)
    try startTunnel(runner, gateway, certificatePassphrase: markers[1], cookie: markers[0])
    var tls = false
    var up = false
    var metadata = false
    var exited = false
    while !exited {
        switch try tunnelEvent(runner, includeDiagnostics: true) {
        case .diagnostic(let line): expectPublicFieldsExclude([line.rawValue], markers: markers)
        case .tlsConnected: #expect(!tls && !up); tls = true
        case .up(let value):
            #expect(tls && !up)
            expectMetadataFieldsExclude(value, markers: markers)
            up = true
            gateway.triggerReconnect()
        case .requestedReconnect: Issue.record("nobody asked for a reconnect")
        case .reconnecting: #expect(up)
        case .metadata(let value):
            #expect(up)
            expectMetadataFieldsExclude(value, markers: markers)
            #expect(value.mtu == 1450)
            metadata = true
            try stopTunnel(runner)
        case .exited(let code):
            expectPublicFieldsExclude([code.rawValue], markers: markers)
            #expect(code == .engineExited)
            exited = true
        }
    }
    #expect(tls && up && metadata)
    try runner.finish(); try gateway.finish()
}

// MARK: How a server says that it carries all traffic

/// What a made-up server sends about routes, and what the runner reports today.
/// The name says what the server means, for each family.
private struct RouteOffer: CustomTestStringConvertible, Sendable {
    let testDescription: String
    /// Headers of AnyConnect, or XML of GlobalProtect.
    let sent: String
    var ipv4: [String] = []
    var ipv6: [String] = []
    var ipv4Excluded: [String] = []
    var isIncomplete = false
    /// What the runner says about each family.
    let offers: [AllTrafficOffer]

    init(testDescription: String, sent: String, ipv4: [String] = [], ipv6: [String] = [], ipv4Excluded: [String] = [], isIncomplete: Bool = false,
         _ ipv4Offer: AllTrafficOffer = .unclear, _ ipv6Offer: AllTrafficOffer = .none) {
        (self.testDescription, self.sent, self.ipv4, self.ipv6) = (testDescription, sent, ipv4, ipv6)
        (self.ipv4Excluded, self.isIncomplete, offers) = (ipv4Excluded, isIncomplete, [ipv4Offer, ipv6Offer])
    }

    func expect(_ metadata: EngineNetworkMetadata, sourceLocation: SourceLocation = #_sourceLocation) {
        #expect(metadata.ipv4?.address.rawValue == "192.0.2.10", sourceLocation: sourceLocation)
        #expect(metadata.ipv6?.address.rawValue == (sent.contains("2001:db8::10") ? "2001:db8::10" : nil), sourceLocation: sourceLocation)
        #expect(metadata.ipv4SplitInclude.map(\.rawValue) == ipv4, sourceLocation: sourceLocation)
        #expect(metadata.ipv6SplitInclude.map(\.rawValue) == ipv6, sourceLocation: sourceLocation)
        #expect(metadata.ipv4SplitExclude.map(\.rawValue) == ipv4Excluded, sourceLocation: sourceLocation)
        #expect(metadata.ipv6SplitExclude.isEmpty, sourceLocation: sourceLocation)
        #expect([metadata.allTrafficIPv4, metadata.allTrafficIPv6] == offers, sourceLocation: sourceLocation)
        #expect(metadata.overflow == (isIncomplete ? .routePrefixes : []), sourceLocation: sourceLocation)
    }
}

/// A complete answer of an AnyConnect server without a word about routes.
private let headersWithoutRoutes = """
X-CSTP-Version: 1\r
X-CSTP-Address: 192.0.2.10\r
X-CSTP-Netmask: 255.255.255.0\r
X-CSTP-MTU: 1400\r

"""
private let ipv6Header = "X-CSTP-Address-IP6: 2001:db8::10/64\r\n"
private let sixtyFourHosts = (0..<64).map { "198.51.100.\($0)/32" }

private func included(_ routes: [String]) -> String {
    routes.map { "X-CSTP-Split-Include: \($0)\r\n" }.joined()
}

/// The library keeps the routes in the reverse of the order they came in.
private let anyConnectOffers = [
    RouteOffer(testDescription: "no list: IPv4 everything by the protocol", sent: "", .byProtocol),
    RouteOffer(testDescription: "no list, both addresses: both families by the protocol", sent: ipv6Header, .byProtocol, .byProtocol),
    RouteOffer(testDescription: "a list for IPv4 only: IPv6 unclear",
               sent: ipv6Header + included(["198.51.100.0/255.255.255.0"]), ipv4: ["198.51.100.0/24"], .none, .unclear),
    RouteOffer(testDescription: "a list for IPv6 only: IPv4 unclear",
               sent: ipv6Header + "X-CSTP-Split-Include-IP6: 2001:db8:1::/64\r\n", ipv6: ["2001:db8:1::/64"], .unclear, .none),
    RouteOffer(testDescription: "a default route: IPv4 explicit",
               sent: included(["0.0.0.0/0.0.0.0", "198.51.100.0/255.255.255.0"]), ipv4: ["198.51.100.0/24", "0.0.0.0/0"], .explicit),
    RouteOffer(testDescription: "both halves: IPv4 explicit",
               sent: included(["0.0.0.0/128.0.0.0", "128.0.0.0/128.0.0.0"]), ipv4: ["128.0.0.0/1", "0.0.0.0/1"], .explicit),
    RouteOffer(testDescription: "one half: no offer", sent: included(["0.0.0.0/128.0.0.0"]), ipv4: ["0.0.0.0/1"], .none),
    RouteOffer(testDescription: "the address 0.0.0.0 alone: no offer",
               sent: included(["0.0.0.0/255.255.255.255"]), ipv4: ["0.0.0.0/32"], .none),
    RouteOffer(testDescription: "a default route: IPv6 explicit",
               sent: ipv6Header + included(["198.51.100.0/24", "::/0"]), ipv4: ["198.51.100.0/24"], ipv6: ["::/0"], .none, .explicit),
    RouteOffer(testDescription: "both halves: IPv6 explicit",
               sent: ipv6Header + included(["198.51.100.0/24", "::/1", "8000::/1"]), ipv4: ["198.51.100.0/24"], ipv6: ["8000::/1", "::/1"], .none, .explicit),
    RouteOffer(testDescription: "only exceptions: IPv4 everything else, by the protocol",
               sent: "X-CSTP-Split-Exclude: 203.0.113.0/255.255.255.0\r\n", ipv4Excluded: ["203.0.113.0/24"], .byProtocol),
    // The kept part cannot tell the next two apart from a server with an offer
    // that was lost: only the mark says that something is missing.
    RouteOffer(testDescription: "a default route that the limit cut off: unclear",
               sent: included(["0.0.0.0/0"] + sixtyFourHosts), ipv4: sixtyFourHosts.reversed(), isIncomplete: true),
    RouteOffer(testDescription: "a default route in a list that the limit cut off: unclear",
               sent: included(sixtyFourHosts + ["0.0.0.0/0"]),
               ipv4: ["0.0.0.0/0"] + sixtyFourHosts.dropFirst().reversed(), isIncomplete: true),
    // The library reads names of headers with their exact letters. This list
    // is lost without a mark, and only the names of the headers tell it from "no list".
    RouteOffer(testDescription: "a list under a name in other letters: unclear",
               sent: "X-CSTP-split-include: 198.51.100.0/255.255.255.0\r\n"),
    // The limit of this: the library drops a name without the exact "X-CSTP-"
    // before it says or keeps anything, so nobody can see that this is a list.
    RouteOffer(testDescription: "only the list under a name all in small letters: not noticed",
               sent: "x-cstp-split-include: 198.51.100.0/255.255.255.0\r\n", .byProtocol),
    // The same with an exception of an offer.
    RouteOffer(testDescription: "a default route and an exception under a name in other letters: unclear",
               sent: included(["0.0.0.0/0"]) + "X-CSTP-Split-exclude: 203.0.113.0/255.255.255.0\r\n", ipv4: ["0.0.0.0/0"]),
]

@Test(arguments: anyConnectOffers) private func anAnyConnectServerSaysWhatItCarries(offer: RouteOffer) throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(headers: headersWithoutRoutes + offer.sent); runner.start()
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up(let metadata) = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    offer.expect(metadata)
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

/// A proxy that writes all names in small letters brings no connection: the
/// library finds no MTU. So it never looks like a server without a list.
@Test func anAnyConnectAnswerWithAllNamesInSmallLettersIsNoConnection() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(headers: (headersWithoutRoutes + included(["198.51.100.0/24"])).lowercased()); runner.start()
    try startTunnel(runner, gateway)
    let event = try tunnelEvent(runner)
    guard case .exited = event else { Issue.record("expected the end, not \(event)"); return }
    try runner.finish(); try gateway.finish()
}

/// Without the empty line at the end the library gives up, so a list that the
/// connection cut off never looks like a short or a missing one.
@Test(arguments: ["", included(["198.51.100.0/255.255.255.0"]), "X-CSTP-Split-Include: 0.0.0.0/0"])
func anAnyConnectAnswerThatWasCutOffIsNoConnection(sent: String) throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.start(headers: headersWithoutRoutes + sent, isCut: true); runner.start()
    try startTunnel(runner, gateway)
    let event = try tunnelEvent(runner)
    guard case .exited = event else { Issue.record("expected the end, not \(event)"); return }
    try runner.finish(); try gateway.finish()
}

/// The next answer replaces the routes without a comparison with the first.
@Test func aReconnectCanTurnAListIntoAnOfferOfEverything() throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startReconnect(headers: headersWithoutRoutes); runner.start()
    try startTunnel(runner, gateway)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up(let first) = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    #expect(first.ipv4SplitInclude.map(\.rawValue) == ["198.51.100.0/24"])
    gateway.triggerReconnect()
    #expect(try tunnelEvent(runner) == .reconnecting)
    guard case .metadata(let second) = try tunnelEvent(runner) else { Issue.record("expected reconnected metadata"); return }
    #expect(second.ipv4SplitInclude.isEmpty)
    #expect(second.overflow.isEmpty)
    #expect(first.allTrafficIPv4 == .none && second.allTrafficIPv4 == .byProtocol)
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}

private func members(_ routes: [String], of element: String = "access-routes") -> String {
    "<\(element)>" + routes.map { "<member>\($0)</member>" }.joined() + "</\(element)>"
}
private let ipv6Element = "<ip-address-v6>2001:db8::10</ip-address-v6>"

/// The library has no rule for a GlobalProtect server without a list, and it
/// repairs a text that was cut off. So nothing is an offer there for now.
private let globalProtectOffers = [
    RouteOffer(testDescription: "no list: unclear", sent: ipv6Element, .unclear, .unclear),
    RouteOffer(testDescription: "empty lists: unclear", sent: ipv6Element + members([]) + members([], of: "access-routes-v6"), .unclear, .unclear),
    RouteOffer(testDescription: "a default route: unclear, as the text may have been repaired",
               sent: ipv6Element + members(["0.0.0.0/0"]), ipv4: ["0.0.0.0/0"], .unclear, .unclear),
    RouteOffer(testDescription: "both halves: unclear",
               sent: members(["0.0.0.0/1", "128.0.0.0/1"]), ipv4: ["128.0.0.0/1", "0.0.0.0/1"]),
    RouteOffer(testDescription: "an IPv6 default route and an IPv4 list: unclear",
               sent: ipv6Element + members(["198.51.100.0/24"]) + members(["::/0"], of: "access-routes-v6"),
               ipv4: ["198.51.100.0/24"], ipv6: ["::/0"], .unclear, .unclear),
    // The address decides about the family, not the element around it.
    RouteOffer(testDescription: "an IPv6 default route in the element for IPv4: unclear",
               sent: ipv6Element + members(["::/0"]), ipv6: ["::/0"], .unclear, .unclear),
    RouteOffer(testDescription: "a default route with exceptions: unclear",
               sent: members(["0.0.0.0/0"]) + members(["203.0.113.0/24"], of: "exclude-access-routes"),
               ipv4: ["0.0.0.0/0"], ipv4Excluded: ["203.0.113.0/24"]),
    RouteOffer(testDescription: "no local network, but no list: unclear",
               sent: "<no-direct-access-to-local-network>yes</no-direct-access-to-local-network>"),
    RouteOffer(testDescription: "a default route that the limit cut off: unclear",
               sent: members(["0.0.0.0/0"] + sixtyFourHosts), ipv4: sixtyFourHosts.reversed(), isIncomplete: true),
]

@Test(arguments: globalProtectOffers) private func aGlobalProtectServerSaysWhatItCarries(offer: RouteOffer) throws {
    try expectGlobalProtect(offer, cut: .none)
}

/// The library repairs a text that ends too early. Nothing in the report tells
/// a list that was cut off from a short or a missing one: not when the server
/// itself sent half a text, and not when the connection ended in the middle of
/// an answer that names no length.
@Test(arguments: [
    RouteOffer(testDescription: "cut off before the first route", sent: "<access-ro"),
    RouteOffer(testDescription: "cut off after the first route",
               sent: "<access-routes><member>198.51.100.0/24</member><mem", ipv4: ["198.51.100.0/24"]),
    // The default route is there, and its exceptions are lost.
    RouteOffer(testDescription: "cut off before the exceptions",
               sent: members(["0.0.0.0/0"]) + "<exclude-access-ro", ipv4: ["0.0.0.0/0"]),
], [TunnelGateway.GlobalProtectCut.withLength, .untilClose])
private func aGlobalProtectTextThatEndsTooEarlyLooksComplete(offer: RouteOffer, cut: TunnelGateway.GlobalProtectCut) throws {
    try expectGlobalProtect(offer, cut: cut)
}

private func expectGlobalProtect(_ offer: RouteOffer, cut: TunnelGateway.GlobalProtectCut) throws {
    let gateway = try TunnelGateway()
    defer { withExtendedLifetime(gateway) {} }
    let runner = try TunnelRunnerFixture()
    defer { withExtendedLifetime(runner) {} }
    gateway.startGlobalProtect(routes: offer.sent, cut: cut); runner.start()
    try startTunnel(runner, gateway, engineProtocol: .globalProtect)
    #expect(try tunnelEvent(runner) == .tlsConnected)
    guard case .up(let metadata) = try tunnelEvent(runner) else { Issue.record("expected up"); return }
    offer.expect(metadata)
    try stopTunnel(runner)
    #expect(try tunnelEvent(runner) == .exited(.engineExited))
    try runner.finish(); try gateway.finish()
}
