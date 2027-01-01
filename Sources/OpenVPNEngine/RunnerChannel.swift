import Darwin
import Foundation
import OpenVPNChannel
import VPNCore

/// The app's end of the private channel to one runner. As long as it is open,
/// the runner knows that the app wants the connection.
final class RunnerChannel: @unchecked Sendable {
    private let descriptor: Int32
    private let lock = NSLock()
    private var isOver = false

    private init(_ descriptor: Int32) { self.descriptor = descriptor }

    /// The last user is gone, also the thread that sends the start.
    deinit { close(descriptor) }

    /// This end, and the one for the runner. Nil when the system refuses.
    static func pair() -> (app: RunnerChannel, runner: FileHandle)? {
        var ends: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &ends) == 0 else { return nil }
        // No program that the app starts may hold the channel open.
        guard ends.allSatisfy({ fcntl($0, F_SETFD, FD_CLOEXEC) == 0 }) else {
            for end in ends { close(end) }
            return nil
        }
        // Room for a question of the server, so that a runner can leave it and
        // end though nobody reads yet.
        var room = Int32(4 * OpenVPNQuestion.maximumBytes)
        guard ends.allSatisfy({ end in
            [SO_SNDBUF, SO_RCVBUF].allSatisfy { setsockopt(end, SOL_SOCKET, $0, &room, socklen_t(MemoryLayout<Int32>.size)) == 0 }
        }) else {
            for end in ends { close(end) }
            return nil
        }
        return (RunnerChannel(ends[0]), FileHandle(fileDescriptor: ends[1], closeOnDealloc: true))
    }

    /// Ends the connection, and a start that is still being sent.
    func hangUp() {
        lock.withLock {
            guard !isOver else { return }
            isOver = true
            OpenVPNChannel.hangUp(descriptor)
        }
    }

    private var isOpen: Bool { lock.withLock { !isOver } }

    /// Waits for the greeting and sends the start, on a thread of its own. Nil
    /// when all of it is out. The start is gone from memory when this returns.
    func send(_ start: StartHolder, expecting greeting: OpenVPNGreeting, within limit: Duration) async -> OpenVPNChannelError? {
        let handOver = HandOver<OpenVPNChannelError>()
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            Thread.detachNewThread { [self] in
                let failure = start.use { message -> OpenVPNChannelError? in
                    do throws(OpenVPNChannelError) {
                        try OpenVPNChannel.start(
                            message, on: descriptor, expecting: greeting, until: .now + limit, isCurrent: { isOpen })
                        return nil
                    } catch { return error }
                }
                if let failure { handOver.put(failure) }
                continuation.resume()
            }
        }
        return handOver.take()
    }
}

extension RunnerChannel {
    /// What a runner that has ended left here. Nil when there is nothing that
    /// can be asked.
    func question(within limit: Duration) async -> OpenVPNQuestion? {
        let handOver = HandOver<OpenVPNQuestion>()
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            Thread.detachNewThread { [self] in
                if let question = readQuestion(until: .now + limit) { handOver.put(question) }
                continuation.resume()
            }
        }
        return handOver.take()
    }

    /// The range that a runner has named before it ended. Nil when there is none.
    func unreadableRange(within limit: Duration) async -> String? {
        let handOver = HandOver<String>()
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            Thread.detachNewThread { [self] in
                if let range = try? OpenVPNChannel.receiveRange(from: descriptor, until: .now + limit) { handOver.put(range) }
                continuation.resume()
            }
        }
        return handOver.take()
    }

    private func readQuestion(until deadline: ContinuousClock.Instant) -> OpenVPNQuestion? {
        guard let cookie = try? OpenVPNChannel.receiveQuestion(from: descriptor, until: deadline) else { return nil }
        return OpenVPNQuestion(cookie)
    }
}

/// Carries a value, also a move-only one, out of the thread that makes it. The side that
/// waits makes this, empty, before the thread starts, so the lock orders both
/// sides. A value that nobody takes is dropped with this, and a secret in it is
/// wiped then (``SecretBytes``).
final class HandOver<Value: ~Copyable & Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value? = nil

    func put(_ value: consuming Value) {
        lock.lock()
        defer { lock.unlock() }
        self.value = consume value
    }

    /// Once. Nil before there is a value.
    func take() -> Value? {
        lock.lock()
        defer { lock.unlock() }
        return value.take()
    }
}

/// Carries the move-only start into the thread that sends it. The keys are
/// wiped with it.
final class StartHolder: @unchecked Sendable {
    private let lock = NSLock()
    private var message: OpenVPNStartMessage?
    private var wasTaken = false, wasDropped = false

    init(_ message: consuming OpenVPNStartMessage) { self.message = consume message }

    /// The thread that sends has the start now.
    var isInUse: Bool { lock.withLock { wasTaken && !wasDropped } }

    /// Lends the start once and drops it before this returns. A second time
    /// there is nothing that could be sent.
    func use(_ body: (borrowing OpenVPNStartMessage) -> OpenVPNChannelError?) -> OpenVPNChannelError? {
        let failure = lend(body)
        lock.withLock { wasDropped = true }
        return failure
    }

    /// The start ends with this function.
    private func lend(_ body: (borrowing OpenVPNStartMessage) -> OpenVPNChannelError?) -> OpenVPNChannelError? {
        guard let message = take() else { return .notSendable }
        return body(message)
    }

    private func take() -> OpenVPNStartMessage? {
        lock.lock()
        defer { lock.unlock() }
        wasTaken = true
        return message.take()
    }
}
