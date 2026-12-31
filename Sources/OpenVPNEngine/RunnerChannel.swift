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
    /// when all of it is out.
    func send(_ start: StartHolder, expecting greeting: OpenVPNGreeting, within limit: Duration) async -> OpenVPNChannelError? {
        await withCheckedContinuation { continuation in
            Thread.detachNewThread { [self] in
                do throws(OpenVPNChannelError) {
                    try OpenVPNChannel.start(
                        start.message, on: descriptor, expecting: greeting, until: .now + limit, isCurrent: { isOpen })
                    continuation.resume(returning: nil)
                } catch { continuation.resume(returning: error) }
            }
        }
    }
}

extension RunnerChannel {
    /// What a runner that has ended left here. Nil when there is nothing that
    /// can be asked.
    func question(within limit: Duration) async -> QuestionHolder? {
        await withCheckedContinuation { continuation in
            Thread.detachNewThread { [self] in continuation.resume(returning: readQuestion(until: .now + limit)) }
        }
    }

    /// The range that a runner has named before it ended. Nil when there is none.
    func unreadableRange(within limit: Duration) async -> String? {
        await withCheckedContinuation { continuation in
            Thread.detachNewThread { [self] in
                continuation.resume(returning: try? OpenVPNChannel.receiveRange(from: descriptor, until: .now + limit))
            }
        }
    }

    private func readQuestion(until deadline: ContinuousClock.Instant) -> QuestionHolder? {
        guard let cookie = try? OpenVPNChannel.receiveQuestion(from: descriptor, until: deadline) else { return nil }
        guard let question = OpenVPNQuestion(cookie) else { return nil }
        return QuestionHolder(question)
    }
}

/// Carries a server's question out of the thread that reads it.
final class QuestionHolder: @unchecked Sendable {
    private let lock = NSLock()
    private var question: OpenVPNQuestion?

    init(_ question: consuming OpenVPNQuestion) { self.question = consume question }

    /// Once.
    func take() -> OpenVPNQuestion? {
        lock.lock()
        defer { lock.unlock() }
        return question.take()
    }
}

/// Carries the move-only start into the thread that sends it. The keys are
/// wiped with it.
final class StartHolder: Sendable {
    let message: OpenVPNStartMessage

    init(_ message: consuming OpenVPNStartMessage) { self.message = message }
}
