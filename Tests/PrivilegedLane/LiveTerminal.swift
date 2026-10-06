#if DEBUG
import Darwin
import Foundation
import PrivilegedLaneSupport
import VPNCore

enum LiveTerminalFailure: String, Error { case unavailable, cancelled, empty, oversized, io, foregroundRestore, termiosRestore }

/// Inputs never become Strings or enter argv/environment/config files.
final class LiveTerminal {
    /// Fixed detail of the last read or restoration failure, for the agent report.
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
    private static func restoring<T: ~Copyable>(_ body: () throws -> T, restore: () throws -> Void) throws -> T {
        let value: T
        do { value = try body() }
        catch { try restore(); throw error }
        try restore()
        return value
    }

    /// The agent is launched outside the terminal's foreground process group,
    /// where reads fail with EIO (measured as root). Take the foreground for
    /// one prompt with SIGTTOU blocked, then hand it back.
    private static func withForeground<T: ~Copyable>(descriptor: Int32,
        foreground: (Int32) -> pid_t = { tcgetpgrp($0) },
        setForeground: (Int32, pid_t) -> Int32 = { tcsetpgrp($0, $1) },
        _ body: () throws -> T) throws -> T {
        var block = sigset_t(), saved = sigset_t()
        sigemptyset(&block); sigaddset(&block, SIGTTOU)
        guard pthread_sigmask(SIG_BLOCK, &block, &saved) == 0 else { throw LiveTerminalFailure.unavailable }
        defer { pthread_sigmask(SIG_SETMASK, &saved, nil) }
        let previous = foreground(descriptor)
        guard previous > 0 else { throw Self.failure("foreground-read", descriptor) }
        let group = getpgrp()
        if previous != group {
            guard setForeground(descriptor, group) == 0 else { throw Self.failure("foreground-" + RootScopedRoute.errnoName(errno), descriptor) }
        }
        return try restoring(body) {
            if previous != group, setForeground(descriptor, previous) != 0 {
                lastFailure = lastFailure == "termios-restore" ? "foreground-restore:termios-restore" : "foreground-restore"
                throw LiveTerminalFailure.foregroundRestore
            }
        }
    }

    func secret(prompt: String, maximumBytes: Int, cancellation: LaneCancellation) throws -> SecretBytes {
        Self.lastFailure = nil
        return try Self.withForeground(descriptor: descriptor) {
            try maskedSecret(prompt: prompt, maximumBytes: maximumBytes, cancellation: cancellation)
        }
    }

    private func maskedSecret(prompt: String, maximumBytes: Int, cancellation: LaneCancellation) throws -> SecretBytes {
        try Self.withMaskedInput(descriptor: descriptor) {
            guard writeLaneReport(Data(prompt.utf8), to: descriptor) == .written else { throw LiveTerminalFailure.io }
            defer { _ = writeLaneReport(Data([10]), to: descriptor) }
            return try Self.readSecret(descriptor: descriptor, maximumBytes: maximumBytes, cancellation: cancellation)
        }
    }

    private static func withMaskedInput<T: ~Copyable>(descriptor: Int32,
        restoreAttributes: (Int32, UnsafePointer<termios>) -> Int32 = { tcsetattr($0, TCSAFLUSH, $1) },
        _ body: () throws -> T) throws -> T {
        var previous = try hideInput(descriptor)
        return try restoring(body) {
            guard restoreAttributes(descriptor, &previous) == 0 else {
                lastFailure = "termios-restore"
                throw LiveTerminalFailure.termiosRestore
            }
        }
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
        try restorationControls()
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

    /// Real pty attributes and input; foreground operations are injected because
    /// openpty does not make its slave this process's controlling terminal.
    private static func restorationControls() throws {
        defer { lastFailure = nil }
        func attributes(_ descriptor: Int32) throws -> termios {
            var value = termios()
            guard tcgetattr(descriptor, &value) == 0 else { throw LiveTerminalFailure.io }
            return value
        }
        func sameAttributes(_ a: termios, _ b: termios) -> Bool {
            a.c_iflag == b.c_iflag && a.c_oflag == b.c_oflag && a.c_cflag == b.c_cflag && a.c_lflag == b.c_lflag
                && a.c_ispeed == b.c_ispeed && a.c_ospeed == b.c_ospeed
                && withUnsafeBytes(of: a.c_cc) { Array($0) } == withUnsafeBytes(of: b.c_cc) { Array($0) }
        }
        for path in 0...2 { // success, cancellation, read error
            for failures in 0...3 { // neither, foreground, attributes, both
                var master: Int32 = -1, slave: Int32 = -1
                guard openpty(&master, &slave, nil, nil, nil) == 0 else { throw LiveTerminalFailure.io }
                defer { Darwin.close(master); Darwin.close(slave) }
                var initial = try attributes(slave)
                defer { _ = tcsetattr(slave, TCSAFLUSH, &initial) }
                var initialMask = sigset_t()
                guard pthread_sigmask(SIG_BLOCK, nil, &initialMask) == 0 else { throw LiveTerminalFailure.io }
                let previousGroup = getpgrp() + 1
                var currentGroup = previousGroup
                var transfers: [pid_t] = []
                var restores = 0
                let failForeground = failures & 1 != 0, failAttributes = failures & 2 != 0
                lastFailure = nil
                var caught: LiveTerminalFailure?
                do {
                    let secret = try withForeground(descriptor: slave, foreground: { fd in
                        fd == slave ? currentGroup : -1
                    }, setForeground: { fd, group in
                        guard fd == slave else { return -1 }
                        transfers.append(group)
                        if group == previousGroup && failForeground { return -1 }
                        currentGroup = group
                        return 0
                    }) {
                        try withMaskedInput(descriptor: slave, restoreAttributes: { fd, value in
                            restores += 1
                            return failAttributes ? -1 : tcsetattr(fd, TCSAFLUSH, value)
                        }) {
                            let hidden = try attributes(slave)
                            guard hidden.c_lflag & tcflag_t(ECHO | ECHONL | ICANON) == 0 else { throw LiveTerminalFailure.io }
                            let cancellation = LaneCancellation()
                            if path == 1 { cancellation.request() }
                            if path == 2 {
                                // A write-only view of the same pty forces EBADF
                                // from read, retaining the fd used for restoration.
                                guard let name = ttyname(slave) else { throw LiveTerminalFailure.io }
                                let writeOnly = Darwin.open(name, O_WRONLY | O_NOCTTY | O_CLOEXEC)
                                guard writeOnly >= 0 else { throw LiveTerminalFailure.io }
                                defer { Darwin.close(writeOnly) }
                                guard writeLaneReport(Data([10]), to: master) == .written else { throw LiveTerminalFailure.io }
                                guard zeovpn_lane_wait_readable(writeOnly, 100) == 1 else { throw LiveTerminalFailure.io }
                                var byte: UInt8 = 0
                                guard Darwin.read(writeOnly, &byte, 1) == -1, errno == EBADF else { throw LiveTerminalFailure.io }
                                return try readSecret(descriptor: writeOnly, maximumBytes: 32, cancellation: cancellation)
                            } else if path == 0 {
                                guard writeLaneReport(Data("masked-control\n".utf8), to: master) == .written else { throw LiveTerminalFailure.io }
                            }
                            return try readSecret(descriptor: slave, maximumBytes: 32, cancellation: cancellation)
                        }
                    }
                    guard path == 0, failures == 0,
                          secret.withUnsafeBytes({ Data($0) == Data("masked-control".utf8) }) else { throw LiveTerminalFailure.io }
                } catch let error as LiveTerminalFailure { caught = error }
                let expected: LiveTerminalFailure? = failForeground ? .foregroundRestore : failAttributes ? .termiosRestore
                    : path == 1 ? .cancelled : path == 2 ? .io : nil
                let expectedDetail: String? = failForeground && failAttributes ? "foreground-restore:termios-restore"
                    : failForeground ? "foreground-restore" : failAttributes ? "termios-restore"
                    : path == 2 ? "read-errno-other:pgrp-errno-other" : nil
                var finalMask = sigset_t()
                guard pthread_sigmask(SIG_BLOCK, nil, &finalMask) == 0,
                      sigismember(&initialMask, SIGTTOU) == sigismember(&finalMask, SIGTTOU),
                      caught == expected, lastFailure == expectedDetail,
                      transfers == [getpgrp(), previousGroup], restores == 1,
                      currentGroup == (failForeground ? getpgrp() : previousGroup) else { throw LiveTerminalFailure.io }
                let final = try attributes(slave)
                if failAttributes {
                    guard final.c_lflag & tcflag_t(ECHO | ECHONL | ICANON) == 0 else { throw LiveTerminalFailure.io }
                } else {
                    guard sameAttributes(initial, final) else { throw LiveTerminalFailure.io }
                }
                if let expected, failures != 0 {
                    let label = "LiveTerminalFailure." + expected.rawValue
                    guard laneFailureLabel(expected) == label,
                          try LaneAgentFailure.decode(LaneAgentFailure.body(expected)) == label + ":" + (expectedDetail ?? "") else {
                        throw LiveTerminalFailure.io
                    }
                }
            }
        }
    }
}
#endif
