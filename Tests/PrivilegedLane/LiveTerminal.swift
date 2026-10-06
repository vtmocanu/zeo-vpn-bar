#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneSupport
import VPNCore

enum LiveTerminalFailure: String, Error { case unavailable, cancelled, empty, oversized, io }

/// Inputs never become Strings or enter argv/environment/config files.
final class LiveTerminal {
    /// Fixed detail of the last read failure, for the agent's failure report.
    nonisolated(unsafe) static var lastFailure: String?
    private let descriptor: Int32
    init() throws {
        guard getuid() != 0, geteuid() != 0 else { throw GuardFailure.desktopRequired }
        descriptor = Darwin.open("/dev/tty", O_RDWR | O_NOFOLLOW | O_CLOEXEC)
        guard descriptor >= 0, isatty(descriptor) == 1 else {
            if descriptor >= 0 { Darwin.close(descriptor) }
            throw LiveTerminalFailure.unavailable
        }
    }
    deinit { Darwin.close(descriptor) }
    static func displayLabel(_ value: String) -> String {
        var scalars = String.UnicodeScalarView()
        var count = 0
        clusters: for character in value {
            var marks = 0
            for scalar in character.unicodeScalars {
                if count == 128 { break clusters }
                switch scalar.properties.generalCategory {
                case .control, .format, .lineSeparator, .paragraphSeparator: scalars.append("\u{FFFD}")
                case .nonspacingMark, .enclosingMark:
                    guard marks < 4 else { continue }
                    marks += 1; scalars.append(scalar)
                default: scalars.append(scalar)
                }
                count += 1
            }
        }
        return String(scalars)
    }
    func options(_ values: [GatewayAuthForm.Option]) throws {
        for value in values {
            let line = "  \(value.index): \(Self.displayLabel(value.label))\n"
            guard writeLaneReport(Data(line.utf8), to: descriptor) == .written else { throw LiveTerminalFailure.io }
        }
    }
    private static func hideInput(_ descriptor: Int32) throws -> termios {
        var previous = termios()
        guard tcgetattr(descriptor, &previous) == 0 else { throw LiveTerminalFailure.unavailable }
        var hidden = previous
        hidden.c_lflag &= ~tcflag_t(ECHO | ECHONL | ICANON)
        withUnsafeMutableBytes(of: &hidden.c_cc) { bytes in
            bytes[Int(VMIN)] = 0
            bytes[Int(VTIME)] = 0
        }
        guard tcsetattr(descriptor, TCSAFLUSH, &hidden) == 0 else { throw LiveTerminalFailure.unavailable }
        return previous
    }
    /// The agent is launched outside the terminal's foreground process group,
    /// where reads fail with EIO (measured as root). Take the foreground for
    /// one prompt with SIGTTOU blocked, then hand it back.
    private func withForeground<T: ~Copyable>(_ body: () throws -> T) throws -> T {
        var block = sigset_t(), saved = sigset_t()
        sigemptyset(&block); sigaddset(&block, SIGTTOU)
        guard pthread_sigmask(SIG_BLOCK, &block, &saved) == 0 else { throw LiveTerminalFailure.unavailable }
        defer { pthread_sigmask(SIG_SETMASK, &saved, nil) }
        let previous = tcgetpgrp(descriptor)
        guard previous > 0 else { throw Self.failure("foreground-read", descriptor) }
        let group = getpgrp()
        if previous != group {
            guard tcsetpgrp(descriptor, group) == 0 else { throw Self.failure("foreground-" + RootScopedRoute.errnoName(errno), descriptor) }
        }
        defer { if previous != group { _ = tcsetpgrp(descriptor, previous) } }
        return try body()
    }

    func secret(prompt: String, maximumBytes: Int, cancellation: LaneCancellation) throws -> SecretBytes {
        try withForeground { try maskedSecret(prompt: prompt, maximumBytes: maximumBytes, cancellation: cancellation) }
    }

    private func maskedSecret(prompt: String, maximumBytes: Int, cancellation: LaneCancellation) throws -> SecretBytes {
        let previous = try Self.hideInput(descriptor)
        var restored = previous
        defer { _ = tcsetattr(descriptor, TCSAFLUSH, &restored) }
        guard writeLaneReport(Data(prompt.utf8), to: descriptor) == .written else { throw LiveTerminalFailure.io }
        defer { _ = writeLaneReport(Data([10]), to: descriptor) }
        return try Self.readSecret(descriptor: descriptor, maximumBytes: maximumBytes, cancellation: cancellation)
    }
    static func readSecret(descriptor: Int32, maximumBytes: Int, cancellation: LaneCancellation) throws -> SecretBytes {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(maximumBytes)
        defer { bytes.withUnsafeMutableBytes { if let base = $0.baseAddress { _ = memset_s(base, $0.count, 0, $0.count) } } }
        let deadline = ContinuousClock.now.advanced(by: .seconds(300))
        while ContinuousClock.now < deadline {
            if cancellation.isRequested { throw LiveTerminalFailure.cancelled }
            let code = zeovpn_lane_wait_readable(descriptor, 100)
            if code < 0 && errno == EINTR { continue }
            guard code >= 0 else { throw failure("select-" + RootScopedRoute.errnoName(errno), descriptor) }
            if code == 0 { continue }
            var byte: UInt8 = 0
            let count = Darwin.read(descriptor, &byte, 1)
            if count < 0 && errno == EINTR { continue }
            guard count == 1 else {
                throw failure(count < 0 ? "read-" + RootScopedRoute.errnoName(errno) : "read-zero", descriptor)
            }
            if byte == 10 || byte == 13 {
                guard !bytes.isEmpty else { throw LiveTerminalFailure.empty }
                return SecretBytes(copying: bytes)
            }
            if byte == 127 || byte == 8 {
                if !bytes.isEmpty { bytes[bytes.count - 1] = 0; bytes.removeLast() }
                continue
            }
            guard bytes.count < maximumBytes, byte != 0 else { throw LiveTerminalFailure.oversized }
            bytes.append(byte)
        }
        throw LiveTerminalFailure.cancelled
    }

    /// Records whether the reader is in the terminal's foreground process group.
    private static func failure(_ detail: String, _ descriptor: Int32) -> LiveTerminalFailure {
        let foreground = tcgetpgrp(descriptor)
        let group = foreground < 0 ? "pgrp-" + RootScopedRoute.errnoName(errno)
            : foreground == getpgrp() ? "foreground" : "background"
        lastFailure = detail + ":" + group
        return .io
    }

    static func selfTest() throws {
        guard displayLabel("option\u{001B}[31m\n\u{202E}tail") == "option\u{FFFD}[31m\u{FFFD}\u{FFFD}tail",
              displayLabel(String(repeating: "a", count: 129)).count == 128,
              displayLabel("A" + String(repeating: "\u{0301}", count: 64) + "B") == "A" + String(repeating: "\u{0301}", count: 4) + "B",
              displayLabel("A" + String(repeating: "\u{20DD}", count: 64)).unicodeScalars.count == 5,
              displayLabel(String(repeating: "a\u{0301}", count: 128)).unicodeScalars.count == 128 else { throw LiveTerminalFailure.io }
        // A device descriptor: poll(2) reports POLLNVAL on macOS, which broke
        // /dev/tty reads (measured as root); the select-based wait does not.
        let device = Darwin.open("/dev/null", O_RDONLY | O_CLOEXEC)
        guard device >= 0 else { throw LiveTerminalFailure.io }
        defer { Darwin.close(device) }
        var probe = pollfd(fd: device, events: Int16(POLLIN), revents: 0)
        guard poll(&probe, 1, 0) == 1, probe.revents & Int16(POLLNVAL) != 0,
              zeovpn_lane_wait_readable(device, 100) == 1 else { throw LiveTerminalFailure.io }
        var master: Int32 = -1
        var slave: Int32 = -1
        guard openpty(&master, &slave, nil, nil, nil) == 0 else { throw LiveTerminalFailure.io }
        guard zeovpn_lane_wait_readable(slave, 50) == 0 else { throw LiveTerminalFailure.io }
        defer { Darwin.close(master); Darwin.close(slave) }
        var previous = try hideInput(slave)
        var hidden = termios()
        guard previous.c_lflag & tcflag_t(ECHO) != 0, tcgetattr(slave, &hidden) == 0,
              hidden.c_lflag & tcflag_t(ECHO | ECHONL | ICANON) == 0 else { throw LiveTerminalFailure.io }
        let planted = Data("masked-control\n".utf8)
        guard writeLaneReport(planted, to: master) == .written else { throw LiveTerminalFailure.io }
        let masked = try readSecret(descriptor: slave, maximumBytes: 32, cancellation: LaneCancellation())
        guard masked.withUnsafeBytes({ Data($0) == Data(planted.dropLast()) }) else { throw LiveTerminalFailure.io }
        var echo = pollfd(fd: master, events: Int16(POLLIN), revents: 0)
        guard poll(&echo, 1, 50) == 0, tcsetattr(slave, TCSAFLUSH, &previous) == 0 else { throw LiveTerminalFailure.io }
        var restored = termios()
        guard tcgetattr(slave, &restored) == 0, restored.c_lflag == previous.c_lflag else { throw LiveTerminalFailure.io }
        // Positive control on the actual echo channel with masking removed.
        guard writeLaneReport(planted, to: master) == .written, poll(&echo, 1, 1000) == 1 else { throw LiveTerminalFailure.io }
        var echoed = [UInt8](repeating: 0, count: 64)
        let count = Darwin.read(master, &echoed, echoed.count)
        guard count > 0, Data(echoed.prefix(count)).range(of: Data("masked-control".utf8)) != nil else { throw LiveTerminalFailure.io }
        func input(_ bytes: [UInt8], maximum: Int = 8, cancelled: Bool = false) throws -> SecretBytes {
            var pair: [Int32] = [-1, -1]
            guard pipe(&pair) == 0 else { throw LiveTerminalFailure.io }
            defer { pair.forEach { Darwin.close($0) } }
            guard writeLaneReport(Data(bytes), to: pair[1]) == .written else { throw LiveTerminalFailure.io }
            let cancellation = LaneCancellation()
            if cancelled { cancellation.request() }
            return try readSecret(descriptor: pair[0], maximumBytes: maximum, cancellation: cancellation)
        }
        let secret = try input([97, 98, 127, 99, 10])
        guard secret.withUnsafeBytes({ Array($0) == [97, 99] }) else { throw LiveTerminalFailure.io }
        do { _ = try input([10]); throw LiveTerminalFailure.io } catch LiveTerminalFailure.empty {}
        do { _ = try input([97, 98, 10], maximum: 1); throw LiveTerminalFailure.io } catch LiveTerminalFailure.oversized {}
        do { _ = try input([0, 10]); throw LiveTerminalFailure.io } catch LiveTerminalFailure.oversized {}
        do { _ = try input([97, 10], cancelled: true); throw LiveTerminalFailure.io } catch LiveTerminalFailure.cancelled {}
    }
}
#endif
