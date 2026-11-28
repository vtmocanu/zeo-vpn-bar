import Foundation

/// A bounded queue of stream frames for one connection: log events for a
/// follow, state events and a final result for a connect or disconnect. A
/// producer never blocks: when the queue is full the oldest frame is dropped
/// and counted, and the next delivered frame carries the count. The newest
/// frame is never the one dropped, so a final result always survives.
public final class ControlFollowQueue: @unchecked Sendable {
    public enum Next: Equatable, Sendable {
        /// A log event, with any dropped count attached.
        case event(ControlLogEvent)
        /// Any other stream frame, with any dropped count attached where the
        /// frame has a field for it.
        case frame(ControlResponse)
        case timedOut
        case finished
    }

    private let condition = NSCondition()
    private let capacity: Int
    private var frames: [ControlResponse] = []
    private var dropped = 0
    private var finished = false
    /// Delivered after every queued frame; never dropped.
    private var terminal: ControlResponse?

    public init(capacity: Int = ControlContract.maximumQueuedFollowFrames) {
        self.capacity = max(1, capacity)
    }

    public func push(_ event: ControlLogEvent) {
        push(frame: .logEvent(event))
    }

    public func push(frame: ControlResponse) {
        condition.lock()
        defer { condition.unlock() }
        guard !finished else { return }
        if frames.count == capacity {
            frames.removeFirst()
            dropped += 1
        }
        frames.append(frame)
        condition.signal()
    }

    /// Ends the stream with a final frame (an action's result) that is held
    /// outside the bounded queue, so no amount of earlier traffic drops it.
    /// It is delivered after every queued frame. Ignored after the stream
    /// ended.
    public func finish(with final: ControlResponse) {
        condition.lock()
        if !finished {
            terminal = final
            finished = true
        }
        condition.broadcast()
        condition.unlock()
    }

    /// Ends the stream; queued frames are still delivered first.
    public func finish() {
        condition.lock()
        finished = true
        condition.broadcast()
        condition.unlock()
    }

    /// The next frame, waiting at most `timeout` seconds.
    public func next(timeout: TimeInterval) -> Next {
        condition.lock()
        defer { condition.unlock() }
        let limit = Date(timeIntervalSinceNow: timeout)
        while frames.isEmpty, terminal == nil, !finished {
            if !condition.wait(until: limit) { break }
        }
        if !frames.isEmpty {
            let frame = frames.removeFirst()
            let count = dropped
            dropped = 0
            switch frame {
            case .logEvent(let event): return .event(count == 0 ? event : event.dropping(count))
            case .stateEvent(let state): return .frame(.stateEvent(count == 0 ? state : state.dropping(count)))
            default: return .frame(frame)
            }
        }
        if let final = terminal {
            terminal = nil
            return .frame(final)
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
