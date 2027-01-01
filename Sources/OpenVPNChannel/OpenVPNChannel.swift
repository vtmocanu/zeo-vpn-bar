import Darwin
import Foundation
import OpenVPNRecordCoding
import VPNCore

public enum OpenVPNChannelError: Error, Equatable, Sendable {
    /// The other side is gone and nothing of the message has come.
    case closed
    /// The message ended too early.
    case cut
    case timedOut
    /// Not the greeting of the runner that the helper started.
    case wrongGreeting
    /// The attempt ended while the app waited for the greeting.
    case notCurrent
    case notSendable
    case otherVersion, tooLarge, malformed
    case ioFailure(errno: Int32)
}

/// The two halves of the private channel. Everything that is wrong ends it: no
/// message is sent twice, and none is skipped.
///
/// All calls block their thread until they are done or `deadline` has passed.
/// The descriptor stays the caller's, who closes it after any error.
public enum OpenVPNChannel {
    /// Of the greeting and of the start.
    static let version: UInt32 = 3

    // MARK: The app's half

    /// Waits for the runner's greeting and then sends the start. Nothing is
    /// sent before the greeting has matched and `isCurrent` has agreed.
    public static func start(
        _ message: borrowing OpenVPNStartMessage, on descriptor: Int32, expecting greeting: OpenVPNGreeting,
        until deadline: ContinuousClock.Instant, isCurrent: () -> Bool
    ) throws(OpenVPNChannelError) {
        guard let record = try? OpenVPNRecordCoding.encode(message.record), record.count <= OpenVPNRecordCoding.maximumBytes,
              OpenVPNRecordCoding.decode(record) == .ready(message.record) else { throw .notSendable }
        let limit = Limit(deadline: deadline)
        let received = try receive(OpenVPNGreeting.byteCount, from: descriptor, within: limit)
        guard greeting.matches(received) else { throw .wrongGreeting }
        guard isCurrent() else { throw .notCurrent }

        let header = OpenVPNStartHeader(
            record: record.count, clientKey: message.clientKey.byteCount(), controlKey: message.controlKey.byteCount(),
            password: message.password.byteCount(), code: message.code.byteCount(), keyPassphrase: message.keyPassphrase.byteCount(),
            question: message.question.byteCount(), usesServerRoutes: message.usesServerRoutes)
        try send(header.bytes, to: descriptor, within: limit)
        try send(Array(record), to: descriptor, within: limit)
        try send(message.clientKey, to: descriptor, within: limit)
        try send(message.controlKey, to: descriptor, within: limit)
        try send(message.password, to: descriptor, within: limit)
        try send(message.code, to: descriptor, within: limit)
        try send(message.keyPassphrase, to: descriptor, within: limit)
        try send(message.question, to: descriptor, within: limit)
    }

    /// The cookie of the question that a runner has left before it ended.
    /// Throws `closed` when there is none.
    public static func receiveQuestion(
        from descriptor: Int32, until deadline: ContinuousClock.Instant
    ) throws(OpenVPNChannelError) -> SecretBytes {
        let limit = Limit(deadline: deadline)
        let count = try receiveCount(from: descriptor, within: limit)
        guard count <= OpenVPNQuestion.maximumBytes else { throw .tooLarge }
        guard let cookie = try receiveSecret(count, from: descriptor, within: limit) else { throw .malformed }
        return cookie
    }

    /// Of a range that a server wants outside the VPN.
    public static let maximumRangeBytes = 600

    /// The range that a runner could not read, in the server's words. To be
    /// cleaned before it is shown. Throws `closed` when there is none.
    public static func receiveRange(
        from descriptor: Int32, until deadline: ContinuousClock.Instant
    ) throws(OpenVPNChannelError) -> String {
        let limit = Limit(deadline: deadline)
        let count = try receiveCount(from: descriptor, within: limit)
        guard count <= maximumRangeBytes else { throw .tooLarge }
        guard count > 0 else { throw .malformed }
        return String(decoding: try receive(count, from: descriptor, within: limit), as: UTF8.self)
    }

    private static func receiveCount(from descriptor: Int32, within limit: Limit) throws(OpenVPNChannelError) -> Int {
        try receive(4, from: descriptor, within: limit).reduce(0) { $0 << 8 | Int($1) }
    }

    // MARK: The runner's half

    public static func greet(
        _ greeting: OpenVPNGreeting, on descriptor: Int32, until deadline: ContinuousClock.Instant
    ) throws(OpenVPNChannelError) {
        let limit = Limit(deadline: deadline)
        var failure: OpenVPNChannelError?
        greeting.write { bytes in
            do throws(OpenVPNChannelError) { try send(bytes, to: descriptor, within: limit) } catch { failure = error }
        }
        if let failure { throw failure }
    }

    /// Leaves the server's question for the app, which reads it when the helper
    /// says that this runner has ended. The helper never gets it.
    public static func leave(
        question cookie: borrowing SecretBytes, on descriptor: Int32, until deadline: ContinuousClock.Instant
    ) throws(OpenVPNChannelError) {
        guard (1...OpenVPNQuestion.maximumBytes).contains(cookie.count) else { throw .notSendable }
        let limit = Limit(deadline: deadline)
        try send(UInt32(cookie.count).bytes, to: descriptor, within: limit)
        var failure: OpenVPNChannelError?
        cookie.withUnsafeBytes { bytes in
            do throws(OpenVPNChannelError) { try send(bytes, to: descriptor, within: limit) } catch { failure = error }
        }
        if let failure { throw failure }
    }

    /// As the question: the app reads it when this runner has ended.
    public static func leave(
        range: String, on descriptor: Int32, until deadline: ContinuousClock.Instant
    ) throws(OpenVPNChannelError) {
        let bytes = Array(range.utf8)
        guard (1...maximumRangeBytes).contains(bytes.count) else { throw .notSendable }
        let limit = Limit(deadline: deadline)
        try send(UInt32(bytes.count).bytes + bytes, to: descriptor, within: limit)
    }

    /// Reads exactly the announced bytes and checks all of them. It does not
    /// wait for the end of the channel, which stays open as long as the app
    /// wants the connection.
    public static func receiveStart(
        from descriptor: Int32, until deadline: ContinuousClock.Instant
    ) throws(OpenVPNChannelError) -> OpenVPNStartMessage {
        try receiveStart(from: descriptor, within: Limit(deadline: deadline))
    }

    static func receiveStart(from descriptor: Int32, within limit: Limit) throws(OpenVPNChannelError) -> OpenVPNStartMessage {
        let header = try OpenVPNStartHeader(receive(OpenVPNStartHeader.byteCount, from: descriptor, within: limit))
        do throws(OpenVPNChannelError) {
            return try receiveParts(header, from: descriptor, within: limit)
        } catch { throw error == .closed ? .cut : error }
    }

    private static func receiveParts(
        _ header: OpenVPNStartHeader, from descriptor: Int32, within limit: Limit
    ) throws(OpenVPNChannelError) -> OpenVPNStartMessage {
        let data = Data(try receive(header.record, from: descriptor, within: limit))
        guard case .ready(let record) = OpenVPNRecordCoding.decode(data) else { throw .malformed }
        let clientKey = try receiveSecret(header.clientKey, from: descriptor, within: limit)
        let controlKey = try receiveSecret(header.controlKey, from: descriptor, within: limit)
        let password = try receiveSecret(header.password, from: descriptor, within: limit)
        let code = try receiveSecret(header.code, from: descriptor, within: limit)
        let keyPassphrase = try receiveSecret(header.keyPassphrase, from: descriptor, within: limit)
        let question = try receiveSecret(header.question, from: descriptor, within: limit)
        let message: OpenVPNStartMessage
        do {
            message = try OpenVPNStartMessage(
                record, clientKey: clientKey, controlKey: controlKey, password: password, code: code, keyPassphrase: keyPassphrase,
                question: question, usesServerRoutes: header.usesServerRoutes)
        } catch { throw .malformed }
        // A start that is complete too late is none.
        _ = try limit.milliseconds()
        return message
    }

    /// Returns when the app is gone or wants the connection to stop. The app
    /// never says anything after the start, so a byte is a fault: `malformed`.
    public static func waitForEnd(of descriptor: Int32) throws(OpenVPNChannelError) {
        var byte: UInt8 = 0
        let count = try withUnsafeMutableBytes(of: &byte) { buffer throws(OpenVPNChannelError) in
            try receiveSome(into: buffer, from: descriptor, within: Limit(deadline: nil))
        }
        guard count == 0 else { throw .malformed }
    }

    /// Ends both directions, and every wait on this end. The system refuses to
    /// end both at once when the other side has ended its own first, and that
    /// side would then wait for ever.
    public static func hangUp(_ descriptor: Int32) {
        shutdown(descriptor, SHUT_WR)
        shutdown(descriptor, SHUT_RD)
    }

    // MARK: Bytes

    /// When a call gives up. Nil waits without end.
    struct Limit {
        let deadline: ContinuousClock.Instant?
        var now: @Sendable () -> ContinuousClock.Instant = { .now }

        /// What is left, as `poll` takes it. Throws `timedOut` when nothing is.
        func milliseconds() throws(OpenVPNChannelError) -> Int32 {
            guard let deadline else { return -1 }
            let left = deadline - now()
            guard left > .zero else { throw .timedOut }
            let (seconds, rest) = left.components
            return Int32(clamping: min(seconds, 3_600) * 1_000 + rest / 1_000_000_000_000_000 + 1)
        }
    }

    private static func receive(
        _ count: Int, from descriptor: Int32, within limit: Limit
    ) throws(OpenVPNChannelError) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: count)
        var failure: OpenVPNChannelError?
        bytes.withUnsafeMutableBytes { buffer in
            do throws(OpenVPNChannelError) { try fill(buffer, from: descriptor, within: limit) } catch { failure = error }
        }
        if let failure { throw failure }
        return bytes
    }

    /// Nil for no bytes. They go only through one small buffer, which is wiped.
    private static func receiveSecret(
        _ count: Int, from descriptor: Int32, within limit: Limit
    ) throws(OpenVPNChannelError) -> SecretBytes? {
        guard count > 0 else { return nil }
        guard var secret = try? SecretBytesBuilder(capacity: count) else { throw .tooLarge }
        let buffer = UnsafeMutableRawBufferPointer.allocate(byteCount: min(count, 4_096), alignment: 1)
        defer {
            _ = memset_s(buffer.baseAddress, buffer.count, 0, buffer.count)
            buffer.deallocate()
        }
        while secret.count < count {
            let part = UnsafeMutableRawBufferPointer(rebasing: buffer.prefix(count - secret.count))
            try fill(part, from: descriptor, within: limit)
            do { try secret.append(contentsOf: UnsafeRawBufferPointer(part)) } catch { throw .tooLarge }
        }
        return secret.finish()
    }

    private static func fill(
        _ buffer: UnsafeMutableRawBufferPointer, from descriptor: Int32, within limit: Limit
    ) throws(OpenVPNChannelError) {
        var done = 0
        while done < buffer.count {
            let count: Int
            do throws(OpenVPNChannelError) {
                count = try receiveSome(
                    into: UnsafeMutableRawBufferPointer(rebasing: buffer[done...]), from: descriptor, within: limit)
                guard count > 0 else { throw .closed }
            } catch { throw error == .closed && done > 0 ? .cut : error }
            done += count
        }
    }

    /// 0 at the end of the channel.
    private static func receiveSome(
        into buffer: UnsafeMutableRawBufferPointer, from descriptor: Int32, within limit: Limit
    ) throws(OpenVPNChannelError) -> Int {
        while true {
            try wait(for: POLLIN, on: descriptor, within: limit)
            let count = recv(descriptor, buffer.baseAddress, buffer.count, MSG_DONTWAIT)
            if count >= 0 { return count }
            let error = errno
            if error == EINTR || error == EAGAIN { continue }
            throw error == ECONNRESET ? .closed : .ioFailure(errno: error)
        }
    }

    private static func send(
        _ secret: borrowing SecretBytes?, to descriptor: Int32, within limit: Limit
    ) throws(OpenVPNChannelError) {
        var failure: OpenVPNChannelError?
        switch secret {
        case .none: return
        case .some(let secret):
            secret.withUnsafeBytes { bytes in
                do throws(OpenVPNChannelError) { try send(bytes, to: descriptor, within: limit) } catch { failure = error }
            }
        }
        if let failure { throw failure }
    }

    private static func send(
        _ bytes: [UInt8], to descriptor: Int32, within limit: Limit
    ) throws(OpenVPNChannelError) {
        var failure: OpenVPNChannelError?
        bytes.withUnsafeBytes { buffer in
            do throws(OpenVPNChannelError) { try send(buffer, to: descriptor, within: limit) } catch { failure = error }
        }
        if let failure { throw failure }
    }

    private static func send(
        _ bytes: UnsafeRawBufferPointer, to descriptor: Int32, within limit: Limit
    ) throws(OpenVPNChannelError) {
        // Otherwise a peer that has gone would end this program with a signal.
        // The system refuses the option once the peer has gone.
        var on: Int32 = 1
        guard setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw errno == EINVAL ? .closed : .ioFailure(errno: errno)
        }
        // The system heeds MSG_DONTWAIT only for receiving.
        let flags = fcntl(descriptor, F_GETFL)
        guard flags >= 0, fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0 else { throw .ioFailure(errno: errno) }
        var done = 0
        while done < bytes.count {
            _ = try limit.milliseconds()
            let rest = UnsafeRawBufferPointer(rebasing: bytes[done...])
            let count = Darwin.send(descriptor, rest.baseAddress, rest.count, 0)
            if count >= 0 {
                done += count
                continue
            }
            let error = errno
            if error == EINTR { continue }
            if error == EAGAIN || error == ENOBUFS {
                try waitForRoom(on: descriptor, within: limit)
                continue
            }
            throw error == EPIPE || error == ECONNRESET ? .closed : .ioFailure(errno: error)
        }
    }

    /// There is never room for a side that does not read any more, and only the
    /// other direction tells that it has gone. Nothing may come on it here.
    private static func waitForRoom(on descriptor: Int32, within limit: Limit) throws(OpenVPNChannelError) {
        let found = try wait(for: POLLOUT | POLLIN, on: descriptor, within: limit)
        if found & POLLOUT != 0 { return }
        throw found & (POLLHUP | POLLERR) != 0 ? .closed : .malformed
    }

    /// What `poll` found.
    @discardableResult
    private static func wait(
        for event: Int32, on descriptor: Int32, within limit: Limit
    ) throws(OpenVPNChannelError) -> Int32 {
        while true {
            let left = try limit.milliseconds()
            var entry = pollfd(fd: descriptor, events: Int16(event), revents: 0)
            let count = poll(&entry, 1, left)
            if count > 0 {
                guard entry.revents & Int16(POLLNVAL) == 0 else { throw .ioFailure(errno: EBADF) }
                // The thread may have slept past the limit since then.
                _ = try limit.milliseconds()
                return Int32(entry.revents)
            }
            guard count == 0 || errno == EINTR else { throw .ioFailure(errno: errno) }
        }
    }
}
