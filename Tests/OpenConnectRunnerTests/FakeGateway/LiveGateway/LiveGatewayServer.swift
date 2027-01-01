import Darwin
import Foundation
import OpenConnectRunnerTestSupport

/// One listening slot, served by its own thread, one client at a time.
public final class LiveSlotServer: @unchecked Sendable {
    public enum Exit: Sendable, Equatable { case stopped, lifetime, attemptLimit, failed }

    public let slot: LiveSlotConfiguration
    public let port: UInt16
    public let pin: String
    private let identity: LiveSlotIdentity
    private var listener: Int32
    private let limits: LiveGatewayLimits
    private let clock: any LiveGatewayClock
    private let exchange: LiveLoginExchange
    /// Whether the slot's in-tunnel DNS responder runs (`--answer-dns`);
    /// only a slot that pushes DNS has one.
    public let answersDNS: Bool
    private let lock = NSLock()
    private var counted = 0

    /// Binds the slot's port on the IPv4 loopback address.
    public init(slot: LiveSlotConfiguration, identity: LiveSlotIdentity, limits: LiveGatewayLimits,
                clock: any LiveGatewayClock = SystemMonotonicClock(), answersDNS: Bool = false) throws(LiveServerError) {
        var bound: UInt16 = 0
        let descriptor = live_gateway_listen(slot.port, &bound)
        guard descriptor >= 0 else { throw descriptor == -EADDRINUSE ? .portUnavailable : .listen }
        self.slot = slot
        self.identity = identity
        self.listener = descriptor
        self.port = bound
        self.pin = identity.pin
        self.limits = limits
        self.clock = clock
        self.exchange = LiveLoginExchange(slot: slot, limits: limits)
        self.answersDNS = answersDNS && slot.dns != nil
    }

    /// Answered queries per tunnel; past it the responder only ignores.
    /// Empty AAAA replies are counted apart, under the same limit.
    public static let maximumAnswersPerTunnel = 64

    /// The replies one tunnel has sent.
    public struct Replies: Equatable, Sendable {
        public var answered = 0
        public var empty = 0
        public init(answered: Int = 0, empty: Int = 0) { self.answered = answered; self.empty = empty }
    }

    /// One data frame's payload through the responder: the reply goes out as
    /// a whole data frame first, and the receipt is emitted only once that
    /// send succeeded; an empty reply has none. Returns false only when the
    /// send failed.
    public static func respond(to payload: [UInt8], slot: LiveSlotConfiguration, replies: inout Replies,
                        send: ([UInt8]) -> Bool, events: (LiveGatewayEvent) -> Void) -> Bool {
        guard let dns = slot.dns, let client = LiveDNSResponder.address(slot.address) else { return true }
        func sent(_ reply: [UInt8]) -> Bool { send(LiveCSTPHeader.encode(.data, length: reply.count) + reply) }
        switch LiveDNSResponder.answer(payload, client: client, dns: dns) {
        case .answered(let reply, let nonce):
            guard replies.answered < maximumAnswersPerTunnel else { return true }
            guard sent(reply) else { return false }
            replies.answered += 1
            events(.dnsQuery(nonce: nonce))
        case .empty(let reply):
            guard replies.empty < maximumAnswersPerTunnel else { return true }
            guard sent(reply) else { return false }
            replies.empty += 1
        case .ignored:
            break
        }
        return true
    }

    deinit { stopListening() }

    /// Attempts counted so far, refused connections included.
    public var attempts: Int { lock.withLock { counted } }

    /// Attempts left before the limit; connections refused while a client is
    /// served never take more than this.
    private var remainingAttempts: UInt32 { UInt32(clamping: max(0, limits.attemptsPerSlot - attempts)) }

    /// Counts refused connections; once the limit is reached the slot stops
    /// listening at once, so the rest of the backlog is never accepted, even
    /// while a client is still being served.
    private func count(_ value: Int) {
        lock.withLock { counted += value }
        if attempts >= limits.attemptsPerSlot { stopListening() }
    }

    /// Only the slot's own thread touches the listener.
    private func stopListening() {
        if listener >= 0 { close(listener) }
        listener = -1
    }

    /// Serves until stopFD is readable, the run deadline passes, or the
    /// attempt limit is reached. Afterwards the slot no longer listens.
    func run(until runDeadline: Int64, stopFD: Int32, events: @escaping @Sendable (LiveGatewayEvent) -> Void) -> Exit {
        defer { stopListening() }
        while attempts < limits.attemptsPerSlot {
            let left = runDeadline - clock.milliseconds()
            guard left > 0 else { return .lifetime }
            let client = live_gateway_accept(listener, stopFD, slice(left))
            if client == -ETIMEDOUT { continue }
            if client == -ECANCELED { return .stopped }
            guard client >= 0 else { return .failed }
            count(1)
            var connection = Connection(server: self, descriptor: client, acceptedAt: clock.milliseconds(),
                                        runDeadline: runDeadline, stopFD: stopFD, events: events)
            connection.serve()
            if connection.cancelled { return .stopped }
        }
        events(.attemptLimit)
        return .attemptLimit
    }

    func slice(_ milliseconds: Int64) -> Int32 {
        Int32(clamping: max(0, min(milliseconds, limits.pollSliceMilliseconds)))
    }

    /// One accepted connection: TLS, one HTTP request, then either a reply
    /// and close, or the tunnel.
    private struct Connection {
        let server: LiveSlotServer
        let descriptor: Int32
        let acceptedAt: Int64
        let runDeadline: Int64
        let stopFD: Int32
        let events: @Sendable (LiveGatewayEvent) -> Void
        var cancelled = false
        private var connection: OpaquePointer?

        init(server: LiveSlotServer, descriptor: Int32, acceptedAt: Int64, runDeadline: Int64, stopFD: Int32,
             events: @escaping @Sendable (LiveGatewayEvent) -> Void) {
            self.server = server
            self.descriptor = descriptor
            self.acceptedAt = acceptedAt
            self.runDeadline = runDeadline
            self.stopFD = stopFD
            self.events = events
        }

        private var limits: LiveGatewayLimits { server.limits }
        private var now: Int64 { server.clock.milliseconds() }

        mutating func serve() {
            var error: Int32 = 0
            guard let created = live_gateway_conn_new(server.identity.pointer, descriptor, &error) else { return }
            connection = created
            defer { live_gateway_conn_free(created) }
            guard handshake(), hasRequiredCertificate(), let request = readRequest() else { return }
            switch server.exchange.reply(to: request, acceptedAt: acceptedAt, now: now) {
            case .http(let status, let body, let cookie, let event):
                if let event { events(event) }
                _ = send(Array(Self.response(status: status, body: body, setCookie: cookie).utf8))
            case .tunnel(let headers):
                guard send(Array("HTTP/1.1 200 CONNECTED\r\n\(headers)\r\n".utf8)) else { return }
                events(.tunnelOpen)
                tunnel()
                events(.tunnelClosed)
            }
        }

        /// True for a slot that asks for no certificate.
        private func hasRequiredCertificate() -> Bool {
            guard server.slot.clientCertificateFile != nil else { return true }
            var digest = [UInt8](repeating: 0, count: 32)
            guard live_gateway_conn_client_certificate(connection, &digest) == 0 else {
                events(.certificateRefused)
                return false
            }
            let digits = Array("0123456789abcdef")
            events(.certificateAccepted(sha256: String(digest.flatMap { [digits[Int($0 >> 4)], digits[Int($0 & 15)]] })))
            return true
        }

        private static func response(status: Int, body: String, setCookie: String?) -> String {
            let reason = [200: "OK", 400: "Bad Request", 401: "Unauthorized", 404: "Not Found"][status] ?? "Error"
            var head = "HTTP/1.1 \(status) \(reason)\r\nContent-Type: text/xml\r\nContent-Length: \(body.utf8.count)\r\n"
            if let setCookie { head += "Set-Cookie: \(setCookie); Secure\r\n" }
            return head + "Connection: close\r\n\r\n" + body
        }

        /// Waits up to the earlier of deadline and the run deadline, one
        /// slice at a time so the clock is rechecked.
        private mutating func remaining(until deadline: Int64) -> Int32? {
            let left = min(deadline, runDeadline) - now
            return left > 0 ? server.slice(left) : nil
        }

        private mutating func handshake() -> Bool {
            let deadline = acceptedAt + limits.handshakeMilliseconds
            while let timeout = remaining(until: deadline) {
                var refused: UInt32 = 0
                let result = live_gateway_conn_handshake(connection, timeout, server.listener, stopFD,
                                                         server.remainingAttempts, &refused)
                server.count(Int(refused))
                if result == 0 { return true }
                if result == -ECANCELED { cancelled = true; return false }
                if result == -EACCES { events(.certificateMissing) }
                if result != -ETIMEDOUT { return false }
            }
            return false
        }

        /// Reads exactly `count` bytes, never past them. Returns them with the
        /// time the first one arrived; `completeBy` maps that time to the
        /// absolute deadline for the rest.
        private mutating func receive(_ count: Int, firstByteBy firstDeadline: Int64,
                                      completeBy: (Int64) -> Int64) -> (bytes: [UInt8], startedAt: Int64)? {
            var bytes: [UInt8] = []
            var startedAt = firstDeadline
            var deadline = firstDeadline
            while bytes.count < count {
                guard let timeout = remaining(until: deadline) else { return nil }
                var chunk = [UInt8](repeating: 0, count: count - bytes.count)
                var refused: UInt32 = 0
                let received = chunk.withUnsafeMutableBytes {
                    live_gateway_conn_recv(connection, $0.baseAddress, $0.count, timeout, server.listener, stopFD,
                                           server.remainingAttempts, &refused)
                }
                server.count(Int(refused))
                if received == -Int(ETIMEDOUT) { continue }
                if received == -Int(ECANCELED) { cancelled = true; return nil }
                guard received > 0 else { return nil }
                if bytes.isEmpty {
                    startedAt = now
                    deadline = completeBy(startedAt)
                }
                bytes += chunk.prefix(received)
            }
            return (bytes, startedAt)
        }

        private mutating func readRequest() -> LiveHTTPRequest? {
            var bytes: [UInt8] = []
            var deadline = now + limits.firstByteMilliseconds
            while true {
                guard let timeout = remaining(until: deadline) else { return nil }
                // Never read more than one byte past the cap.
                var chunk = [UInt8](repeating: 0, count: min(4_096, limits.requestBytes + 1 - bytes.count))
                var refused: UInt32 = 0
                let received = chunk.withUnsafeMutableBytes {
                    live_gateway_conn_recv(connection, $0.baseAddress, $0.count, timeout, server.listener, stopFD,
                                           server.remainingAttempts, &refused)
                }
                server.count(Int(refused))
                if received == -Int(ETIMEDOUT) { continue }
                if received == -Int(ECANCELED) { cancelled = true; return nil }
                guard received > 0 else { return nil }
                if bytes.isEmpty { deadline = now + limits.requestMilliseconds }
                bytes += chunk.prefix(received)
                switch LiveHTTPRequestParser.parse(bytes, limits: limits) {
                case .incomplete: continue
                case .invalid: return nil
                case .complete(let request): return request
                }
            }
        }

        /// Not sliced: a send cannot resume part-way, and stopFD still ends it.
        private mutating func send(_ bytes: [UInt8]) -> Bool {
            let left = min(now + limits.sendMilliseconds, runDeadline) - now
            guard left > 0 else { return false }
            let result = bytes.withUnsafeBytes {
                live_gateway_conn_send(connection, $0.baseAddress, $0.count, Int32(clamping: left), stopFD)
            }
            if result == -ECANCELED { cancelled = true }
            return result == 0
        }

        /// Answers DPD and keepalive until the client disconnects; checks
        /// every header before reading its payload, and discards the rest.
        private mutating func tunnel() {
            var idleDeadline = now + limits.tunnelIdleMilliseconds
            var replies = LiveSlotServer.Replies()
            while true {
                let window = limits.frameMilliseconds
                guard let header = receive(LiveCSTPHeader.size, firstByteBy: idleDeadline, completeBy: { $0 + window }),
                      let frame = LiveCSTPHeader.parse(header.bytes, maximumLength: limits.frameBytes) else { return }
                // The whole frame, payload included, within the window of its first byte.
                let frameDeadline = header.startedAt + window
                var payload: [UInt8] = []
                if frame.length > 0 {
                    guard let body = receive(frame.length, firstByteBy: frameDeadline, completeBy: { _ in frameDeadline })
                    else { return }
                    payload = body.bytes
                }
                switch frame.kind {
                case .dpdRequest:
                    guard send(LiveCSTPHeader.encode(.dpdResponse)) else { return }
                case .disconnect:
                    return
                case .data where server.answersDNS:
                    let events = self.events
                    guard LiveSlotServer.respond(to: payload, slot: server.slot, replies: &replies,
                                                 send: { send($0) }, events: events) else { return }
                case .data, .compressed, .dpdResponse, .keepalive:
                    break
                }
                idleDeadline = now + limits.tunnelIdleMilliseconds
            }
        }
    }
}

public enum LiveServerError: Error, Equatable, Sendable { case listen, portUnavailable, stopPipe }

/// Runs every slot until a stop request, end of input, the lifetime, or every
/// slot's attempt limit.
public final class LiveGatewayRun: @unchecked Sendable {
    private let servers: [LiveSlotServer]
    private let limits: LiveGatewayLimits
    private let clock: any LiveGatewayClock
    private let stopRead: Int32
    private let stopWrite: Int32
    private let lock = NSLock()
    private var stopReason: LiveGatewayStop?

    public init(servers: [LiveSlotServer], limits: LiveGatewayLimits,
                clock: any LiveGatewayClock = SystemMonotonicClock()) throws(LiveServerError) {
        var pipeEnds: [Int32] = [-1, -1]
        guard pipe(&pipeEnds) == 0 else { throw .stopPipe }
        for end in pipeEnds { _ = fcntl(end, F_SETFD, FD_CLOEXEC) }
        _ = fcntl(pipeEnds[1], F_SETFL, O_NONBLOCK)
        stopRead = pipeEnds[0]
        stopWrite = pipeEnds[1]
        self.servers = servers
        self.limits = limits
        self.clock = clock
    }

    deinit {
        close(stopRead)
        close(stopWrite)
    }

    /// Safe from any thread, more than once; the first reason wins.
    public func requestStop(_ reason: LiveGatewayStop = .requested) {
        lock.withLock { if stopReason == nil { stopReason = reason } }
        var byte: UInt8 = 1
        _ = write(stopWrite, &byte, 1)
    }

    /// Blocks until the run ends. With `input`, its end of file stops the
    /// run; anything read from it is discarded. A blocking reader thread
    /// watches it: in a run of the built fixture with a FIFO as standard
    /// input, the earlier poll-based watch never saw end of file after the
    /// last writer closed.
    public func run(input: Int32? = nil, events: @escaping @Sendable (String, LiveGatewayEvent) -> Void) -> LiveGatewayStop {
        let deadline = clock.milliseconds() + limits.lifetimeMilliseconds
        let finished = DispatchGroup()
        let exits = SlotExits()
        var donePipe: [Int32] = [-1, -1]
        guard pipe(&donePipe) == 0 else { return .failed }
        defer { close(donePipe[0]); close(donePipe[1]) }
        for server in servers {
            finished.enter()
            let doneWrite = donePipe[1]
            let thread = Thread { [stopRead] in
                let exit = server.run(until: deadline, stopFD: stopRead) { events(server.slot.name, $0) }
                exits.append(exit)
                var byte: UInt8 = 1
                _ = write(doneWrite, &byte, 1)
                finished.leave()
            }
            thread.start()
        }
        if let input {
            Thread { [self] in
                var discard = [UInt8](repeating: 0, count: 512)
                while true {
                    let count = discard.withUnsafeMutableBytes { read(input, $0.baseAddress, $0.count) }
                    if count > 0 || (count < 0 && errno == EINTR) { continue }
                    requestStop(.endOfInput)
                    return
                }
            }.start()
        }
        var finishedSlots = 0
        while stopReasonValue == nil {
            let left = deadline - clock.milliseconds()
            guard left > 0 else { requestStop(.lifetime); break }
            var ready = [pollfd(fd: stopRead, events: Int16(POLLIN), revents: 0),
                         pollfd(fd: donePipe[0], events: Int16(POLLIN), revents: 0)]
            let result = poll(&ready, nfds_t(ready.count), Int32(clamping: min(left, limits.pollSliceMilliseconds)))
            if result < 0 && errno != EINTR { requestStop(.failed); break }
            if ready[1].revents & Int16(POLLIN) != 0 {
                var byte: UInt8 = 0
                if read(donePipe[0], &byte, 1) == 1 { finishedSlots += 1 }
                if finishedSlots == servers.count {
                    let all = exits.values
                    requestStop(all.allSatisfy { $0 == .attemptLimit } ? .attemptLimit
                                : all.contains(.lifetime) ? .lifetime : .failed)
                }
            }
        }
        // Wake every slot thread and wait for each to release its client.
        var byte: UInt8 = 1
        _ = write(stopWrite, &byte, 1)
        finished.wait()
        return stopReasonValue ?? .failed
    }

    private var stopReasonValue: LiveGatewayStop? { lock.withLock { stopReason } }
}

private final class SlotExits: @unchecked Sendable {
    private let lock = NSLock()
    private var exits: [LiveSlotServer.Exit] = []
    func append(_ exit: LiveSlotServer.Exit) { lock.withLock { exits.append(exit) } }
    var values: [LiveSlotServer.Exit] { lock.withLock { exits } }
}
