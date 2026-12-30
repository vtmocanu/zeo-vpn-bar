import Darwin
import Dispatch
import Foundation

/// The `--serve-live` role: fixed slots, fixed ports and production limits.
/// Only the state directory comes from the command line.
public enum LiveGatewayMain {
    public static let slots = [LiveSlotConfiguration.slotA, .slotB]

    /// Exit codes: 0 stopped on request or end of input; 75 ended by its own
    /// lifetime or attempt limit; 78 state directory or key file refused; 69
    /// a fixed port is in use; 70 anything else. Refusals print one fixed
    /// reason, never a path, request text or library error.
    /// `pushDNS` adds each slot's fixed scoped DNS to its tunnel headers and
    /// its readiness line. `answerDNS` (only with `pushDNS`) runs each slot's
    /// in-tunnel DNS responder, whose receipts are `dns-query` lines.
    public static func serve(directoryPath: String, stopOnEndOfInput: Bool, pushDNS: Bool = false,
                             answerDNS: Bool = false, slots: [LiveSlotConfiguration] = slots) -> Int32 {
        let output = LiveOutput()
        let directory: LiveStateDirectory
        var servers: [LiveSlotServer] = []
        do {
            directory = try LiveStateDirectory(path: directoryPath)
        } catch {
            output.line(failure: "state-directory-refused")
            return 78
        }
        for slot in slots.map({ pushDNS ? $0.pushingDNS() : $0 }) {
            let identity: LiveSlotIdentity
            do {
                identity = try LiveSlotIdentity(directory: directory, slot: slot, limits: .production)
            } catch {
                output.line(failure: "key-file-refused")
                return 78
            }
            do {
                servers.append(try LiveSlotServer(slot: slot, identity: identity, limits: .production,
                                                  answersDNS: pushDNS && answerDNS))
            } catch LiveServerError.portUnavailable {
                output.line(failure: "port-unavailable")
                return 69
            } catch {
                output.line(failure: "listen-failed")
                return 70
            }
        }
        let run: LiveGatewayRun
        do { run = try LiveGatewayRun(servers: servers, limits: .production) } catch {
            output.line(failure: "fixture-refused")
            return 70
        }
        signal(SIGINT, SIG_IGN)
        signal(SIGTERM, SIG_IGN)
        signal(SIGPIPE, SIG_IGN)
        let queue = DispatchQueue(label: "live-gateway-signals")
        let sources = [SIGINT, SIGTERM].map { number in
            let source = DispatchSource.makeSignalSource(signal: number, queue: queue)
            source.setEventHandler { run.requestStop(.requested) }
            source.resume()
            return source
        }
        defer { sources.forEach { $0.cancel() } }
        for server in servers {
            output.line(LiveGatewayOutput.readyLine(slot: server.slot.name, port: server.port, pin: server.pin, dns: server.slot.dns))
        }
        let stop = run.run(input: stopOnEndOfInput ? STDIN_FILENO : nil) { slot, event in
            output.line(LiveGatewayOutput.eventLine(slot: slot, event: event))
        }
        output.line(LiveGatewayOutput.stoppedLine(stop))
        switch stop {
        case .requested, .endOfInput: return 0
        case .lifetime, .attemptLimit: return 75
        case .failed: return 70
        }
    }

    /// Offline checks the fixture runs in `--self-test`: the descriptor rules,
    /// pin stability, and the strict request and frame parsers.
    public static func selfTest() throws {
        let base = FileManager.default.temporaryDirectory.appendingPathComponent("zeo-live-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: base, withIntermediateDirectories: false,
            attributes: [.posixPermissions: NSNumber(value: 0o700)])
        defer { try? FileManager.default.removeItem(at: base) }
        var pins: [String] = []
        for slot in slots {
            let first = try LiveSlotIdentity(directory: LiveStateDirectory(path: base.path), slot: slot, limits: .production)
            let second = try LiveSlotIdentity(directory: LiveStateDirectory(path: base.path), slot: slot, limits: .production)
            guard first.pin == second.pin else { throw SelfTestFailure.pin }
            pins.append(first.pin)
        }
        // Each slot has its own key, so its own pin.
        guard Set(pins).count == slots.count else { throw SelfTestFailure.pin }
        let slot = LiveSlotConfiguration.slotA
        let key = base.appendingPathComponent(slot.serverKeyFile).path
        guard chmod(key, 0o644) == 0 else { throw SelfTestFailure.setup }
        do { _ = try LiveStateDirectory(path: base.path).readKey(named: slot.serverKeyFile); throw SelfTestFailure.keyMode }
        catch LiveStateError.keyMode {}
        guard chmod(base.path, 0o755) == 0 else { throw SelfTestFailure.setup }
        do { _ = try LiveStateDirectory(path: base.path); throw SelfTestFailure.directoryMode }
        catch LiveStateError.directoryMode {}
        guard chmod(base.path, 0o700) == 0 else { throw SelfTestFailure.setup }
        let limits = LiveGatewayLimits.production
        let good = Array("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n".utf8)
        guard case .complete = LiveHTTPRequestParser.parse(good, limits: limits),
              LiveHTTPRequestParser.parse(Array("POST / HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".utf8),
                                          limits: limits) == .invalid,
              LiveHTTPRequestParser.parse(Array("POST / HTTP/1.1\nHost: x\r\n\r\n".utf8), limits: limits) == .invalid,
              LiveCSTPHeader.parse(LiveCSTPHeader.encode(.dpdRequest), maximumLength: limits.frameBytes) != nil,
              LiveCSTPHeader.parse(LiveCSTPHeader.encode(.data, length: limits.frameBytes + 1),
                                   maximumLength: limits.frameBytes) == nil else { throw SelfTestFailure.parser }
    }

    enum SelfTestFailure: Error { case setup, pin, keyMode, directoryMode, parser }
}

/// Whole lines to standard output, unbuffered and never interleaved.
private final class LiveOutput: @unchecked Sendable {
    private let lock = NSLock()

    func line(_ text: String) {
        lock.withLock {
            let bytes = Array((text + "\n").utf8)
            var offset = 0
            while offset < bytes.count {
                let written = bytes[offset...].withUnsafeBytes { write(STDOUT_FILENO, $0.baseAddress, $0.count) }
                if written < 0 && errno == EINTR { continue }
                if written <= 0 { return }
                offset += written
            }
        }
    }

    func line(failure reason: String) {
        line("{\"caseID\":\"desktop-gateway\",\"reason\":\"\(reason)\",\"status\":\"fail\"}")
    }
}
