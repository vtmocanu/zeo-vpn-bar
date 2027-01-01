import Darwin
import Dispatch
import EngineRunnerProtocol
import Foundation
import OpenConnectRunnerTestSupport
@testable import OpenConnectRunnerCore
import Testing
import VPNCore

// What a gateway sees when the helper stops a VPN (#148): that the session is
// over, once, and no connection that says nothing.

/// The value that must be in no frame and in no trace.
private let secret = "fixture-cookie"

/// Whether the bytes hold it, as it is or as a part of anything written in
/// base64, which is how the frames carry a secret.
private func holdsSecret(_ data: Data) -> Bool {
    let encoded = (0..<3).map { shift -> Data in
        let text = Data(repeating: 0, count: shift) + Data(secret.utf8)
        let characters = text.base64EncodedString().replacingOccurrences(of: "=", with: "")
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        // Without the first and the last ones, which depend on the bytes beside it.
        return Data(characters.dropFirst([0, 2, 3][shift]).dropLast(text.count % 3 == 0 ? 0 : 1).utf8)
    }
    return ([Data(secret.utf8)] + encoded).contains { data.range(of: $0) != nil }
}

/// A gateway with one thread, which brings the tunnel up and then follows the
/// test's script. Only that thread uses `pointer`.
private final class GoodbyeGateway: @unchecked Sendable {
    /// What came after the tunnel was up.
    struct Seen {
        /// AnyConnect's disconnect packets on the tunnel connection.
        var goodbyes = 0
        /// GlobalProtect's sign-outs, and how many of them had the cookie.
        var logouts = 0, logoutsWithCookie = 0
        /// Connections that ended without a byte of TLS.
        var empty = 0
        /// Those of them that were closed without a byte of anything.
        var unsent = 0
        /// Those that began TLS and left before it was complete, and those that
        /// ended after it without a whole request.
        var refusedTLS = 0, unfinished = 0
        /// Any of these on which the cookie came nevertheless.
        var leftWithCookie = 0
        /// Connections that got no answer at all, and were taken.
        var silent = 0
        /// Requests of another kind: a repair of the session.
        var repairs = 0
        /// Tunnels that such a repair brought up again.
        var repaired = 0
        /// A repair's request this long after the stop is none that was on its way.
        var lateRepairs = 0
        /// The highest number of the runner's own packets that arrived.
        var lastPacket: UInt32 = 0
        /// Data packets that came after the goodbye packet.
        var dataAfterGoodbye = 0
        /// The gateway's own packets, sent after the goodbye and taken by the
        /// connection, and whether that connection was seen to end.
        var lateSent = 0, tunnelEnded = false
        /// The tunnel connection did not show its end yet at a look after the
        /// next connection's arrival, how long after that its end was read, and
        /// how many packets were read in between.
        var tunnelOpenBesideNext = false, endAfterNext: Duration?, packetsAfterNext = 0
        /// It was seen to end while no other connection waited: proven the right
        /// way round. Neither: both were there at the same look.
        var tunnelEndedFirst = false
    }

    enum Logout { case answered, silentBeforeTLS, silentAfterRequest, anotherKey }

    let kind: OpenConnectProtocol
    let port: UInt16
    let host: String
    let pin: ServerPin
    private let pointer: OpaquePointer
    private let lock = NSLock()
    private var seenValue = Seen()
    private var problemValue: Int32 = 0
    private var overValue = false, hasThread = false, hasEnded = false
    private var stoppedValue: ContinuousClock.Instant?
    private let isReady = DispatchSemaphore(value: 0)
    private let closeNow = DispatchSemaphore(value: 0)
    private let ended = DispatchSemaphore(value: 0)

    init(_ kind: OpenConnectProtocol) throws {
        var error: Int32 = 0
        pointer = try #require(fake_gateway_new(&error))
        self.kind = kind
        port = fake_gateway_port(pointer)
        host = String(cString: fake_gateway_host(pointer))
        pin = try #require(ServerPin(rawValue: String(cString: fake_gateway_pin(pointer))))
    }
    deinit { fake_gateway_free(pointer) }

    private func note(_ change: (inout Seen) -> Void) { lock.lock(); change(&seenValue); lock.unlock() }
    private func failed(_ code: Int32) { lock.lock(); if problemValue == 0 { problemValue = code }; lock.unlock() }
    private var isOver: Bool { lock.lock(); defer { lock.unlock() }; return overValue }
    func markStop() { lock.lock(); stoppedValue = .now; lock.unlock() }
    private var isLongAfterStop: Bool {
        lock.lock(); defer { lock.unlock() }
        return stoppedValue.map { $0.duration(to: .now) > .seconds(1) } ?? false
    }

    private func run(_ script: @escaping @Sendable (GoodbyeGateway) -> Void) {
        lock.lock(); hasThread = true; lock.unlock()
        Thread { script(self); self.ended.signal() }.start()
    }
    func waitReady() throws { try #require(isReady.wait(timeout: .now() + 30) == .success) }

    /// Nothing can arrive any more when the runner has ended: a connection to
    /// this Mac is in the queue as soon as the runner has made it.
    func finish() throws -> Seen {
        try #require(end())
        lock.lock(); defer { lock.unlock() }
        #expect(problemValue == 0)
        return seenValue
    }

    /// Ends the thread, whatever the test has done so far. Every wait of the
    /// scripts has a limit of its own.
    @discardableResult func end() -> Bool {
        lock.lock(); overValue = true; let isRunning = hasThread && !hasEnded; lock.unlock()
        guard isRunning else { return true }
        // A script waits for it twice at most.
        closeNow.signal(); closeNow.signal()
        guard ended.wait(timeout: .now() + 60) == .success else { return false }
        lock.lock(); hasEnded = true; lock.unlock()
        return true
    }

    // MARK: Scripts

    /// Up, then whatever comes is read. `sends` writes packets into the tunnel
    /// all the time.
    func serve(_ logout: Logout = .answered, sends: Bool = false) {
        run { gateway in
            guard gateway.bringUp() else { return }
            gateway.watchTunnel(sends: sends)
            gateway.takeConnections(logout)
        }
    }
    /// Takes the first connection and says nothing.
    func stallSignIn() {
        run { gateway in
            let result = fake_gateway_accept_without_tls(gateway.pointer)
            if result != 0 { gateway.failed(result) }
            gateway.isReady.signal()
            gateway.takeConnections(.answered)
        }
    }
    /// The runner is up only a while after the gateway's answer, so a script
    /// closes the tunnel when the test says so.
    private func closeWhenTold() {
        if closeNow.wait(timeout: .now() + 60) != .success { failed(-ETIMEDOUT) }
        fake_gateway_close_connection(pointer)
    }
    /// Up, then closes the tunnel when told and says nothing on the repair's
    /// connection.
    func stallRepair() {
        run { gateway in
            guard gateway.bringUp(signals: false) else { return }
            gateway.closeWhenTold()
            let result = fake_gateway_accept_without_tls(gateway.pointer)
            if result != 0 { gateway.failed(result) }
            gateway.isReady.signal()
            gateway.takeConnections(.answered)
        }
    }
    /// Up, then closes the tunnel when told and answers every repair.
    func serveUntilClose() {
        run { gateway in
            guard gateway.bringUp() else { return }
            gateway.closeWhenTold()
            gateway.takeConnections(.answered)
        }
    }
    /// Before the script: it also notes a connection that carried nothing.
    func watchUnsent() { fake_gateway_watch_unsent(pointer) }
    /// Up, then closes the tunnel when told, and answers the repair's request
    /// when told again.
    func holdRepair() {
        run { gateway in
            guard gateway.bringUp(signals: false) else { return }
            gateway.closeWhenTold()
            let result = fake_gateway_read_request(gateway.pointer)
            // Each kind begins a repair with one of these, and with its cookie.
            let isRepair = gateway.has(secret) && (gateway.has("CONNECT /CSCOSSLC/tunnel")
                || gateway.has("POST /ssl-vpn/getconfig.esp") || gateway.has("GET /ssl-tunnel-connect.sslvpn?"))
            if result != 0 || !isRepair { gateway.failed(result == 0 ? -EINVAL : result) }
            gateway.isReady.signal()
            if gateway.closeNow.wait(timeout: .now() + 30) != .success { gateway.failed(-ETIMEDOUT) }
            _ = gateway.answerSession()
            gateway.takeConnections(.answered)
        }
    }
    func closeTunnel() { closeNow.signal() }
    func answerRepair() { closeNow.signal() }

    // MARK: The gateway's thread

    private static let anyConnectHeaders = """
    X-CSTP-Version: 1\r
    X-CSTP-Address: 192.0.2.10\r
    X-CSTP-Netmask: 255.255.255.0\r
    X-CSTP-MTU: 1400\r
    X-CSTP-Keepalive: 60\r
    X-CSTP-DPD: 60\r
    X-CSTP-Split-Include: 198.51.100.0/255.255.255.0\r

    """
    private static let configuration = "<response><ip-address>192.0.2.10</ip-address><netmask>255.255.255.0</netmask><mtu>1400</mtu>"
        + "<ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url><dns><member>192.0.2.53</member></dns></response>"

    private func has(_ text: String) -> Bool { fake_gateway_request_contains(pointer, text) == 1 }

    /// Answers the request that was read, as a part of bringing a session up.
    /// Nil: it is none. True: the tunnel is up with it.
    private func answerSession() -> Bool? {
        let result: Int32, isTunnel: Bool
        if has("CONNECT /CSCOSSLC/tunnel") {
            (result, isTunnel) = (Self.anyConnectHeaders.withCString { fake_gateway_cstp_response(pointer, 200, $0) }, true)
        } else if has("POST /ssl-vpn/getconfig.esp") {
            (result, isTunnel) = (fake_gateway_respond(pointer, Self.configuration), false)
        } else if has("POST /ssl-vpn/hipreportcheck.esp") {
            (result, isTunnel) = (fake_gateway_respond(pointer, "<response><hip-report-needed>no</hip-report-needed></response>"), false)
        } else if has("GET /ssl-tunnel-connect.sslvpn?") {
            (result, isTunnel) = (fake_gateway_gp_tunnel_response(pointer), true)
        } else { return nil }
        return result == 0 && isTunnel
    }

    private func bringUp(signals: Bool = true) -> Bool {
        defer { if signals { isReady.signal() } }
        for _ in 0..<3 {
            let result = fake_gateway_read_request(pointer)
            guard result == 0 else { failed(result); return false }
            guard has(secret), let isUp = answerSession() else { failed(-EINVAL); return false }
            if isUp { return true }
        }
        failed(-EPROTO)
        return false
    }

    private func frame(_ packet: [UInt8]) -> [UInt8] {
        let length = [UInt8(packet.count >> 8), UInt8(packet.count & 255)]
        return kind == .anyConnect ? [0x53, 0x54, 0x46, 1] + length + [0, 0] + packet
            : [0x1a, 0x2b, 0x3c, 0x4d, 8, 0] + length + [1, 0, 0, 0, 0, 0, 0, 0] + packet
    }

    /// The next whole frame of the tunnel: its type (AnyConnect's) and packet.
    private func nextFrame(_ bytes: inout [UInt8]) -> (type: UInt8, packet: [UInt8])? {
        let start: [UInt8] = kind == .anyConnect ? [0x53, 0x54, 0x46, 1] : [0x1a, 0x2b, 0x3c, 0x4d]
        let header = kind == .anyConnect ? 8 : 16, lengthAt = kind == .anyConnect ? 4 : 6
        guard bytes.count >= header else { return nil }
        guard bytes.starts(with: start) else { failed(-EBADMSG); bytes = []; return nil }
        let length = Int(bytes[lengthAt]) << 8 | Int(bytes[lengthAt + 1])
        guard bytes.count >= header + length else { return nil }
        defer { bytes.removeFirst(header + length) }
        return (kind == .anyConnect ? bytes[6] : 0, Array(bytes[header..<(header + length)]))
    }

    /// Reads the tunnel connection until it ends. When a new connection waits,
    /// the client must have closed this one before: that is looked at right
    /// then, before what is left is read.
    private func watchTunnel(sends: Bool) {
        let started = fake_gateway_data_phase(pointer)
        guard started == 0 else { return failed(started) }
        var buffer = [UInt8](repeating: 0, count: 4_096), pending: [UInt8] = []
        var saidGoodbye = false, nextWaits = false, canSend = sends
        var nextSeen: ContinuousClock.Instant?
        var drainEnds: ContinuousClock.Instant?
        while true {
            // The runner has ended, so the end of its connection is here or on
            // its way: everything is read up to it. Without that, a short wait
            // that is over proves nothing, because on a busy Mac it can be over
            // before the read began.
            let isLast = isOver
            var wait: Int32 = canSend ? 1 : 20
            if nextWaits || isLast {
                // All of it together has this limit, also when bytes keep coming.
                let end = drainEnds ?? .now.advanced(by: .seconds(10))
                drainEnds = end
                let left = ContinuousClock.now.duration(to: end) / .milliseconds(1)
                guard left >= 1 else { return failed(-ETIMEDOUT) }
                wait = Int32(left)
            }
            let count = fake_gateway_data_recv(pointer, &buffer, UInt32(buffer.count), wait, -1)
            if let drainEnds, ContinuousClock.now >= drainEnds { return failed(-ETIMEDOUT) }
            if count > 0 {
                pending += buffer[..<Int(count)]
                while let frame = nextFrame(&pending) {
                    if kind == .anyConnect && frame.type == 5 { saidGoodbye = true; note { $0.goodbyes += 1 } }
                    guard frame.type == 0, let number = TunnelPacket.number(frame.packet) else { continue }
                    note {
                        if saidGoodbye { $0.dataAfterGoodbye += 1 }
                        if nextWaits { $0.packetsAfterNext += 1 }
                        $0.lastPacket = max($0.lastPacket, number)
                    }
                }
            } else if count != -ETIMEDOUT {
                // An end, or a reset: that is what closing with unread data gives.
                guard count == 0 || fake_gateway_client_left(pointer) == 1 else { return failed(count) }
                // Looked at after the end, so one that waits may have come later.
                let endedFirst = !nextWaits && fake_gateway_wait_next_client(pointer, 0) != 0
                let after = nextSeen.map { $0.duration(to: .now) }
                return note { $0.tunnelEnded = true; $0.tunnelEndedFirst = endedFirst; $0.endAfterNext = after }
            } else if nextWaits || isLast {
                // Not read to its end: that says nothing about the order.
                return failed(count)
            }
            if canSend && !nextWaits && !isLast {
                let bytes = frame(TunnelPacket.make(1, isLate: saidGoodbye))
                let result = fake_gateway_data_send(pointer, bytes, UInt32(bytes.count), 10_000, -1)
                if result == 0 { if saidGoodbye { note { $0.lateSent += 1 } } } else {
                    // The client has left; what it sent before is still read.
                    canSend = false
                    if result == -ETIMEDOUT { failed(result) }
                }
            }
            if !nextWaits && fake_gateway_wait_next_client(pointer, 0) == 0 {
                nextWaits = true
                nextSeen = .now
                if fake_gateway_client_closing(pointer) == 0 { note { $0.tunnelOpenBesideNext = true } }
            }
        }
    }

    private func takeConnections(_ logout: Logout) {
        while true {
            let isLast = isOver
            guard fake_gateway_wait_next_client(pointer, 20) == 0 else {
                if isLast { return }
                continue
            }
            switch logout {
            case .silentBeforeTLS:
                let result = fake_gateway_accept_without_tls(pointer)
                if result == 0 { note { $0.silent += 1 } } else { failed(result) }
                hold()
                continue
            case .anotherKey:
                let result = fake_gateway_rotate_server_key(pointer)
                if result != 0 { failed(result) }
            case .answered, .silentAfterRequest: break
            }
            guard fake_gateway_read_request(pointer) == 0 else {
                let hasCookie = has(secret)
                if hasCookie { note { $0.leftWithCookie += 1 } }
                let hasHello = fake_gateway_saw_client_hello(pointer) == 1, hasTLS = fake_gateway_stage(pointer) > 3
                let isUnsent = fake_gateway_closed_without_a_byte(pointer) == 1
                note {
                    if hasTLS { $0.unfinished += 1 } else if hasHello { $0.refusedTLS += 1 }
                    else { $0.empty += 1; if isUnsent { $0.unsent += 1 } }
                }
                continue
            }
            if has("POST /ssl-vpn/logout.esp") {
                let hasCookie = has(secret)
                note { $0.logouts += 1; if hasCookie { $0.logoutsWithCookie += 1 } }
                if logout == .silentAfterRequest { hold(); continue }
                _ = fake_gateway_respond(pointer, "<response status=\"success\"></response>")
            } else {
                let isLate = isLongAfterStop
                note { $0.repairs += 1; if isLate { $0.lateRepairs += 1 } }
                if answerSession() == true { note { $0.repaired += 1 } }
            }
        }
    }
    private func hold() { while !isOver { usleep(1_000) } }
}

/// An IPv4 packet with a number, and a mark for one that the gateway sent
/// after the goodbye.
private enum TunnelPacket {
    static func make(_ number: UInt32, isLate: Bool = false) -> [UInt8] {
        [0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 10, 192, 0, 2, 1, 0x5A, 0xA5, isLate ? 1 : 0, 0]
            + (0..<4).map { UInt8(truncatingIfNeeded: number >> (24 - 8 * $0)) }
    }
    private static func body<Bytes: Collection<UInt8>>(_ packet: Bytes) -> [UInt8]? {
        let bytes = Array(packet)
        return bytes.count == 28 && bytes[20] == 0x5A && bytes[21] == 0xA5 ? bytes : nil
    }
    static func number<Bytes: Collection<UInt8>>(_ packet: Bytes) -> UInt32? {
        body(packet).map { $0.suffix(4).reduce(0) { $0 << 8 | UInt32($1) } }
    }
    static func isLate<Bytes: Collection<UInt8>>(_ packet: Bytes) -> Bool { body(packet).map { $0[22] == 1 } ?? false }
}

private final class GoodbyeRunner: @unchecked Sendable {
    /// How the session ended, as the helper and a reader of the log see it.
    struct Ending {
        let exit: TunnelExitCode?
        let elapsed: Duration
        let trace: [String]
        let frames: [Data]
        var saidGoodbye: Bool { trace.contains("goodbye.begin") }
        var wasForced: Bool { trace.contains("watcher.endInput") }
        var showsSecret: Bool { trace.contains { holdsSecret(Data($0.utf8)) } || frames.contains(where: holdsSecret) }
        /// The helper was told of a repaired session: it was up before the stop.
        let repairs: Int
    }

    private let helper: Int32, runner: Int32, tunnel: Int32, packets: Int32
    private let gateway: GoodbyeGateway
    private let done = DispatchSemaphore(value: 0)
    private let writerEnded = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var trace: [String] = []
    private var frames: [Data] = []
    private var budget = RunnerStreamBudget()
    private var stoppedAt: ContinuousClock.Instant?
    private var endedAt: ContinuousClock.Instant?
    private var lastWritten: UInt32 = 0
    private var writes = false, hasWriter = false
    private var readerEnds = false, hasReader = false
    private var received = (all: 0, late: 0)
    private let readerEnded = DispatchSemaphore(value: 0)
    private var hasThread = false, repairs = 0

    init(_ gateway: GoodbyeGateway) throws {
        var commands: [Int32] = [-1, -1], traffic: [Int32] = [-1, -1]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &commands) == 0)
        try #require(socketpair(AF_UNIX, SOCK_DGRAM, 0, &traffic) == 0)
        (helper, runner, tunnel, packets) = (commands[0], commands[1], traffic[0], traffic[1])
        self.gateway = gateway
        var timeout = timeval(tv_sec: 30, tv_usec: 0)
        try #require(setsockopt(helper, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size)) == 0)
        try #require(fcntl(packets, F_SETFL, O_NONBLOCK) == 0)
    }
    deinit { [helper, runner, tunnel, packets].forEach { close($0) } }

    func start(goodbyeLimit: DispatchTimeInterval) throws {
        hasThread = true
        Thread {
            _ = OpenConnectRunnerMain.runTunnel(on: self.runner, tunnelDescriptor: self.tunnel, identityDescriptor: -1,
                                                routeProbe: { _ in false }, goodbyeLimit: goodbyeLimit, trace: { label in
                self.lock.lock(); self.trace.append(label); self.lock.unlock()
            })
            self.lock.lock(); self.endedAt = .now; self.lock.unlock()
            _ = shutdown(self.runner, SHUT_WR)
            self.done.signal()
        }.start()
        let value = gateway.kind == .anyConnect ? secret : "user=fixture-login&authcookie=\(secret)&portal=fixture-portal"
        var cookie = try SecretBytesBuilder(capacity: value.utf8.count)
        for byte in value.utf8 { try cookie.append(byte) }
        let command = TunnelRunnerCommand.tunnelStart(try TunnelStartCommand(
            engineProtocol: gateway.kind, connectURL: EngineConnectURL(rawValue: "https://localhost:\(gateway.port)/")!,
            gatewayAddress: IPAddressLiteral(rawValue: gateway.host)!, serverPin: gateway.pin, cookie: cookie.finish(),
            certificatePassphrase: nil))
        let frame = try RunnerFrameCodec.encode(command)
        // The search for the cookie finds it where it is.
        try #require(frame.withUnsafeBytes { holdsSecret(Data($0)) })
        try RunnerFrameIO.writeFrame(frame, to: helper, stream: .helperToTunnel)
    }

    private func nextEvent() throws -> TunnelRunnerEvent {
        let frame = try RunnerFrameIO.readFrame(from: helper, stream: .tunnelToHelper, budget: &budget)
        frames.append(frame.withUnsafeBytes { Data($0) })
        let event = try frame.withUnsafeBytes { try RunnerFrameCodec.decodeTunnelEvent($0) }
        if case .metadata = event { repairs += 1 }
        return event
    }
    func waitUp() throws {
        while true {
            switch try nextEvent() {
            case .up: return
            case .exited(let code): Issue.record("ended before it was up: \(code)"); throw RunnerProtocolError.endOfStream
            default: continue
            }
        }
    }

    /// The helper's stop, or the end of the helper itself.
    func stop(closesChannel: Bool = false) throws {
        lock.lock(); stoppedAt = .now; lock.unlock()
        gateway.markStop()
        if closesChannel {
            try #require(shutdown(helper, SHUT_WR) == 0)
        } else {
            let frame = try RunnerFrameCodec.encode(TunnelRunnerCommand.stop)
            try RunnerFrameIO.writeFrame(frame, to: helper, stream: .helperToTunnel)
        }
    }

    /// The stop has shut the connection down: nothing that the gateway sends
    /// from now on can come before it.
    func waitShutdown() throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(30))
        while ContinuousClock.now < deadline {
            lock.lock(); let isStopped = trace.contains("watcher.socketShutdown=0"); lock.unlock()
            if isStopped { return }
            usleep(200)
        }
        Issue.record("the stop was not carried out"); throw RunnerProtocolError.endOfStream
    }

    func ending() throws -> Ending {
        var exit: TunnelExitCode?
        do { while true { if case .exited(let code) = try nextEvent() { exit = code } } }
        catch RunnerProtocolError.endOfStream {}
        try #require(waitDone())
        lock.lock(); defer { lock.unlock() }
        return Ending(exit: exit, elapsed: try #require(stoppedAt).duration(to: try #require(endedAt)), trace: trace, frames: frames, repairs: repairs)
    }

    private func waitDone() -> Bool {
        guard done.wait(timeout: .now() + 60) == .success else { return false }
        done.signal()
        return true
    }
    /// Ends every thread, whatever the test has done so far: the runner sees
    /// its helper gone.
    func end() {
        stopTraffic()
        _ = shutdown(helper, SHUT_RDWR)
        if hasThread && !waitDone() { Issue.record("the runner did not end") }
    }

    // MARK: Traffic

    /// Writes numbered packets into the tunnel and reads the gateway's, until
    /// `stopTraffic`.
    func startTraffic() {
        (writes, hasWriter, hasReader) = (true, true, true)
        Thread {
            var family = UInt32(AF_INET).bigEndian
            let prefix = withUnsafeBytes(of: &family) { Array($0) }
            var number: UInt32 = 0
            while true {
                self.lock.lock(); let goesOn = self.writes; self.lock.unlock()
                guard goesOn else { break }
                let packet = prefix + TunnelPacket.make(number + 1)
                if write(self.packets, packet, packet.count) == packet.count {
                    number += 1
                    self.lock.lock(); self.lastWritten = number; self.lock.unlock()
                }
                usleep(100)
            }
            self.writerEnded.signal()
        }.start()
        Thread {
            var buffer = [UInt8](repeating: 0, count: 2_048)
            while true {
                // Read before the socket, so that nothing that came is left.
                self.lock.lock(); let isLast = self.readerEnds; self.lock.unlock()
                let count = read(self.packets, &buffer, buffer.count)
                if count > 4 {
                    let isLate = TunnelPacket.isLate(buffer[4..<count])
                    self.lock.lock(); self.received.all += 1; if isLate { self.received.late += 1 }; self.lock.unlock()
                } else if isLast { break } else { usleep(200) }
            }
            self.readerEnded.signal()
        }.start()
    }
    var packetsWritten: UInt32 { lock.lock(); defer { lock.unlock() }; return lastWritten }
    var packetsReceived: (all: Int, late: Int) { lock.lock(); defer { lock.unlock() }; return received }
    func stopTraffic() {
        lock.lock(); writes = false; readerEnds = true; lock.unlock()
        for (isThere, semaphore) in [(hasWriter, writerEnded), (hasReader, readerEnded)] where isThere {
            if semaphore.wait(timeout: .now() + 30) != .success { Issue.record("the traffic did not end") }
        }
        (hasWriter, hasReader) = (false, false)
    }
}

private let kinds: [OpenConnectProtocol] = [.anyConnect, .globalProtect]
/// Before #148 no stop said goodbye, so a few rounds are enough. The large
/// number is for a change in this area.
private let rounds = 1...(ProcessInfo.processInfo.environment["ZEOVPN_GOODBYE_STRESS"] == "1" ? 320 : 10)
private let trafficRounds = 1...(ProcessInfo.processInfo.environment["ZEOVPN_GOODBYE_STRESS"] == "1" ? 160 : 3)
/// The helper ends a runner by force this long after the stop.
private let helperLimit = Duration.seconds(5)
/// Without a forced end the library stays in a connection that says nothing
/// for about 40 seconds. Below that, a busy Mac gets its time.
private let wellBelowTheLibrary = Duration.seconds(20)
/// So long that no test reaches it: a goodbye is not cut off on a busy Mac, and
/// an end that should come at once is not taken for one that waited.
private let generousLimit = DispatchTimeInterval.seconds(60)

/// Ends both sides in every case, also when the test stops half-way.
private func withSession(_ kind: OpenConnectProtocol, goodbyeLimit: DispatchTimeInterval = generousLimit,
                         _ script: (GoodbyeGateway) -> Void, _ body: (GoodbyeGateway, GoodbyeRunner) throws -> Void) throws {
    let gateway = try GoodbyeGateway(kind)
    defer { if !gateway.end() { Issue.record("the gateway did not end") } }
    let runner = try GoodbyeRunner(gateway)
    defer { runner.end() }
    script(gateway)
    try runner.start(goodbyeLimit: goodbyeLimit)
    try body(gateway, runner)
}

@Test(arguments: kinds, rounds) func aStopTellsTheGatewayOnce(kind: OpenConnectProtocol, round: Int) throws {
    try withSession(kind, { $0.serve() }) { gateway, runner in
        try runner.waitUp()
        try gateway.waitReady()
        usleep([2_000, 20_000, 60_000][round % 3])
        try runner.stop()
        let ending = try runner.ending(), seen = try gateway.finish()
        #expect(ending.exit == .engineExited)
        #expect(ending.saidGoodbye)
        #expect(!ending.wasForced)
        #expect(!ending.showsSecret)
        #expect(seen.goodbyes == (kind == .anyConnect ? 1 : 0))
        #expect(seen.logouts == (kind == .globalProtect ? 1 : 0))
        #expect(seen.logoutsWithCookie == seen.logouts)
        #expect(seen.empty == 0 && seen.refusedTLS == 0 && seen.unfinished == 0)
        #expect(seen.repairs == 0 && seen.leftWithCookie == 0)
        #expect(seen.tunnelEnded && !seen.tunnelOpenBesideNext)
    }
}

/// With the limit that the app has. The helper's own limit is not reached, and
/// the library's is not waited for.
@Test(arguments: [false, true]) func aGatewayThatDoesNotAnswerTheSignOutHoldsTheStopShortly(afterRequest: Bool) throws {
    try withSession(.globalProtect, goodbyeLimit: AuthControl.goodbyeLimit,
                    { $0.serve(afterRequest ? .silentAfterRequest : .silentBeforeTLS) }) { gateway, runner in
        try runner.waitUp()
        try runner.stop()
        let ending = try runner.ending(), seen = try gateway.finish()
        #expect(ending.exit == .engineExited)
        #expect(ending.saidGoodbye)
        #expect(ending.wasForced)
        #expect(ending.elapsed > .milliseconds(1_900))
        #expect(ending.elapsed < helperLimit)
        // The gateway had it: the request, or the connection that it left alone.
        #expect(seen.logouts == (afterRequest ? 1 : 0) && seen.silent == (afterRequest ? 0 : 1))
        #expect(!ending.showsSecret)
    }
}

enum StalledAt: CaseIterable, Sendable { case signIn, repair }

@Test(arguments: kinds, StalledAt.allCases) func aStopWhileNothingStandsIsForced(kind: OpenConnectProtocol, stalled: StalledAt) throws {
    try withSession(kind, { stalled == .signIn ? $0.stallSignIn() : $0.stallRepair() }) { gateway, runner in
        if stalled == .repair { try runner.waitUp(); gateway.closeTunnel() }
        try gateway.waitReady()
        try runner.stop()
        let ending = try runner.ending(), seen = try gateway.finish()
        #expect(!ending.saidGoodbye)
        #expect(ending.wasForced)
        #expect(ending.elapsed < wellBelowTheLibrary)
        #expect(seen.logouts == 0)
        #expect(!ending.showsSecret)
    }
}

/// The sign-out would go to a server that the user has not approved.
@Test func aSignOutGoesOnlyToTheServerWithTheRightKey() throws {
    try withSession(.globalProtect, { $0.serve(.anotherKey) }) { gateway, runner in
        try runner.waitUp()
        try runner.stop()
        let ending = try runner.ending(), seen = try gateway.finish()
        #expect(ending.exit == .engineExited)
        #expect(ending.saidGoodbye)
        // The runner began TLS, saw the key, and ended it long before the
        // limit: only the check of the key does that here.
        #expect(seen.refusedTLS == 1)
        #expect(ending.wasForced)
        #expect(ending.elapsed < wellBelowTheLibrary)
        #expect(seen.logouts == 0 && seen.repairs == 0 && seen.unfinished == 0)
        #expect(!ending.showsSecret)
    }
}

@Test(arguments: kinds) func aHelperThatIsGoneIsNotWaitedFor(kind: OpenConnectProtocol) throws {
    try withSession(kind, { $0.serve() }) { gateway, runner in
        try runner.waitUp()
        try runner.stop(closesChannel: true)
        let ending = try runner.ending(), seen = try gateway.finish()
        #expect(!ending.saidGoodbye)
        #expect(ending.wasForced)
        #expect(ending.elapsed < wellBelowTheLibrary)
        #expect(seen.logouts == 0)
        #expect(!ending.showsSecret)
    }
}

/// Packets are written on both sides all the time. Those that the library
/// takes before it notices the stop are allowed, and their number is printed.
///
/// AnyConnect: no packet of ours comes after the goodbye. For the other
/// direction: one that the gateway sent after the goodbye did not come back, in
/// the rounds in which it could send one. In the others the connection was
/// already closed.
///
/// GlobalProtect has no goodbye in the tunnel, so nothing is counted after one.
/// Its sign-out comes on a new connection. The gateway takes that one only when
/// it has read the tunnel's to its end, and no request can be sent before, so
/// the tunnel carries nothing beside or after the sign-out's request. A reset
/// counts as an end: nothing more can come on that connection.
///
/// Which comes first, the tunnel's end or the new connection, is not claimed
/// here. By reading: the library closes the one before it makes the other, but
/// the system first delivers what was written before the close.
@Test(arguments: kinds, trafficRounds) func noPacketIsCarriedAfterTheGoodbye(kind: OpenConnectProtocol, round: Int) throws {
    try withSession(kind, { $0.serve(sends: true) }) { gateway, runner in
        try runner.waitUp()
        runner.startTraffic()
        let deadline = ContinuousClock.now.advanced(by: .seconds(30))
        while (runner.packetsWritten < 200 || runner.packetsReceived.all < 20) && ContinuousClock.now < deadline { usleep(1_000) }
        let before = runner.packetsWritten
        // The test shows nothing without traffic in both directions.
        try #require(before >= 200 && runner.packetsReceived.all >= 20)
        try runner.stop()
        let ending = try runner.ending()
        runner.stopTraffic()
        let seen = try gateway.finish(), received = runner.packetsReceived
        print("Stop under traffic, \(kind): \(before) packets written before the stop, the last one at the gateway is \(seen.lastPacket); "
            + "\(received.all) came back; "
            + (kind == .anyConnect ? "\(seen.lateSent) sent after the goodbye, \(received.late) of them came back; " : "")
            + "tunnel seen to end first: \(seen.tunnelEndedFirst), closing not yet seen beside the next connection: \(seen.tunnelOpenBesideNext), "
            + "its end read after: \(seen.endAfterNext.map { "\($0)" } ?? "-") and \(seen.packetsAfterNext) packets")
        #expect(seen.lastPacket > 0)
        #expect(ending.exit == .engineExited)
        #expect(ending.saidGoodbye && !ending.wasForced)
        #expect(!ending.showsSecret)
        if kind == .anyConnect {
            #expect(seen.goodbyes == 1)
            #expect(seen.dataAfterGoodbye == 0)
            #expect(received.late == 0)
            // Something was sent after it, or the connection was already closed.
            #expect(seen.lateSent > 0 || seen.tunnelEnded)
        } else {
            #expect(seen.logouts == 1 && seen.logoutsWithCookie == 1)
            #expect(seen.tunnelEnded)
        }
    }
}

/// The library can begin to repair the connection right when the stop comes.
/// The server has closed the session's connection here, and in this case it can
/// get no sign-out from us.
@Test(arguments: kinds, rounds) func aGatewayThatClosesAtTheStopGetsNoNewSession(kind: OpenConnectProtocol, round: Int) throws {
    try withSession(kind, { $0.serveUntilClose() }) { gateway, runner in
        try runner.waitUp()
        try gateway.waitReady()
        if round.isMultiple(of: 2) { gateway.closeTunnel(); try runner.stop() } else { try runner.stop(); gateway.closeTunnel() }
        let ending = try runner.ending(), seen = try gateway.finish()
        print("Closed at the stop, \(kind), \(round): goodbye \(ending.saidGoodbye), forced \(ending.wasForced), sign-outs \(seen.logouts), "
            + "empty \(seen.empty), TLS left \(seen.refusedTLS), no request \(seen.unfinished), repairs \(seen.repairs), up again \(seen.repaired)")
        #expect(ending.elapsed < wellBelowTheLibrary)
        #expect(ending.saidGoodbye || ending.wasForced)
        #expect(seen.lateRepairs == 0)
        #expect(seen.logouts <= 1 && seen.goodbyes <= 1)
        // The repair's connection can have been under way when the stop came.
        // Two for GlobalProtect are the test's tolerance for what was seen a few
        // times; the cause is not proven.
        let left = seen.empty + seen.refusedTLS + seen.unfinished
        if left > 1 { print("Two connections left, \(kind), \(round): \(ending.trace.suffix(40).joined(separator: " "))") }
        #expect(left <= (kind == .globalProtect ? 2 : 1))
        #expect(seen.leftWithCookie == 0 && seen.unfinished == 0)
        // At most the one whose answer was under way: each other was told to the helper.
        #expect(seen.repaired <= ending.repairs + 1)
        if !ending.wasForced && ending.repairs == 0 {
            // A goodbye that was not cut off left no room for a repair. The one
            // connection above can be there: the library saw the end first and
            // had begun to connect when it noticed the stop.
            #expect(seen.repairs == 0)
        }
        #expect(!ending.showsSecret)
    }
}

/// The same in a fixed order: the repair's request is at the gateway, the stop
/// is carried out, and only then the gateway answers.
@Test(arguments: kinds) func anAnswerAfterTheStopRepairsNothing(kind: OpenConnectProtocol) throws {
    try withSession(kind, { $0.watchUnsent(); $0.holdRepair() }) { gateway, runner in
        try runner.waitUp()
        gateway.closeTunnel()
        try gateway.waitReady()
        try runner.stop()
        try runner.waitShutdown()
        gateway.answerRepair()
        let ending = try runner.ending(), seen = try gateway.finish()
        #expect(ending.wasForced && !ending.saidGoodbye)
        #expect(ending.elapsed < wellBelowTheLibrary)
        #expect(ending.repairs == 0)
        // No request came after that one.
        #expect(seen.repairs == 0 && seen.repaired == 0 && seen.logouts == 0)
        #expect(seen.leftWithCookie == 0)
        if seen.empty + seen.refusedTLS + seen.unfinished > 0 {
            print("Connections left after the stop, \(kind): empty \(seen.empty), TLS left \(seen.refusedTLS), no request \(seen.unfinished): "
                + ending.trace.suffix(40).joined(separator: " "))
        }
        // A GlobalProtect repair that fails, here by the stop, goes on to the
        // library's sign-out, which opens a new connection. The library hands the
        // socket over, connects and only then looks for the cancel, so the
        // gateway may get one connection without a byte. AnyConnect opens none.
        let taken = ending.trace.filter { $0 == "socket.capturedAfterCancel" }.count
        let afterTheStop = ending.trace.drop { $0 != "watcher.endInput" }.contains("socket.capturedAfterCancel")
        #expect(seen.empty <= (kind == .globalProtect && taken == 1 && afterTheStop ? 1 : 0))
        #expect(seen.unsent == seen.empty)
        #expect(seen.refusedTLS == 0)
        #expect(seen.unfinished == 0)
        #expect(!ending.showsSecret)
    }
}
