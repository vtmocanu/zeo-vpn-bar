import Foundation

/// A bounded queue of follow events for one connection. A producer never
/// blocks: when the queue is full the oldest event is dropped and counted,
/// and the next delivered event carries the count.
public final class ControlFollowQueue: @unchecked Sendable {
    public enum Next: Equatable, Sendable {
        case event(ControlLogEvent)
        case timedOut
        case finished
    }

    private let condition = NSCondition()
    private let capacity: Int
    private var events: [ControlLogEvent] = []
    private var dropped = 0
    private var finished = false

    public init(capacity: Int = ControlContract.maximumQueuedFollowFrames) {
        self.capacity = max(1, capacity)
    }

    public func push(_ event: ControlLogEvent) {
        condition.lock()
        defer { condition.unlock() }
        guard !finished else { return }
        if events.count == capacity {
            events.removeFirst()
            dropped += 1
        }
        events.append(event)
        condition.signal()
    }

    /// Ends the stream; queued events are still delivered first.
    public func finish() {
        condition.lock()
        finished = true
        condition.broadcast()
        condition.unlock()
    }

    /// The next event, waiting at most `timeout` seconds.
    public func next(timeout: TimeInterval) -> Next {
        condition.lock()
        defer { condition.unlock() }
        let limit = Date(timeIntervalSinceNow: timeout)
        while events.isEmpty, !finished {
            if !condition.wait(until: limit) { break }
        }
        if !events.isEmpty {
            let event = events.removeFirst()
            let count = dropped
            dropped = 0
            return .event(count == 0 ? event : event.dropping(count))
        }
        return finished ? .finished : .timedOut
    }
}

/// What the app answers to one request: the frames to send at once and, for
/// a follow, the queue that feeds later frames and how to unsubscribe it.
public struct ControlAnswer: Sendable {
    public let frames: [ControlResponse]
    public let follow: ControlFollowQueue?
    public let unsubscribe: (@Sendable () -> Void)?

    public init(frames: [ControlResponse], follow: ControlFollowQueue? = nil, unsubscribe: (@Sendable () -> Void)? = nil) {
        self.frames = frames
        self.follow = follow
        self.unsubscribe = unsubscribe
    }

    public static func refusal(_ error: ControlError) -> ControlAnswer {
        ControlAnswer(frames: [.error(error)])
    }
}

/// Answers decoded requests. The app's implementation reads its model on the
/// main actor; tests use a fake.
public protocol ControlRequestHandling: Sendable {
    /// `stillWanted` turns false once the connection gave up waiting; an
    /// implementation checks it before doing work, so an abandoned follow
    /// registers nothing.
    func answer(_ request: ControlRequest, stillWanted: @escaping @Sendable () -> Bool) async -> ControlAnswer
}
