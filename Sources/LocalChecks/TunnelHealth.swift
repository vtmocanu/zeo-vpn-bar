/// Judges one connection from what its DNS servers answer and what its tunnel
/// receives (PRD #4, M6). It holds no clock and no socket: the caller asks the
/// servers, reads the count of received packets, and tells the time.
///
/// Silent servers alone only degrade the connection. The rescue needs a tunnel
/// that receives nothing either, so it never cuts a connection that works.
public struct TunnelHealth: Sendable {
    /// What the caller has to do after a round.
    public enum Step: Equatable, Sendable {
        case none
        /// Ask for one reconnect with the session the connection has, and
        /// call `rescueRan()` once it is known to have begun.
        case reconnect
        /// The reconnect did not help: end the connection.
        case end
    }

    public struct Limits: Sendable {
        /// Every server silent for this long: the connection is degraded.
        public var degraded: Duration = .seconds(90)
        /// Also no packet for this long: the rescue, and the same again for
        /// the end after it.
        public var frozen: Duration = .seconds(180)
        public init() {}
    }

    private let limits: Limits
    /// The last answer, or when counting began.
    private var lastAnswer: ContinuousClock.Instant?
    /// The last answer or packet, or when counting began.
    private var lastSign: ContinuousClock.Instant?
    private var received: UInt64?
    /// The one rescue has run, and nothing has come since.
    public private(set) var isRescued = false
    /// No server has answered for a while. A detail of the connection, not a
    /// state of it.
    public private(set) var isDegraded = false

    public init(limits: Limits = Limits()) { self.limits = limits }

    /// Nothing can be said now: the connection is being made or repaired, the
    /// Mac has just woken, there is no network, or the way to the servers is
    /// out. Counting starts anew at the next round. A used rescue stays used.
    public mutating func pause() { (lastAnswer, lastSign, received) = (nil, nil, nil) }

    /// The reconnect that was asked for has begun. Without this the end never
    /// follows: a reconnect that nobody made has not failed, and is asked for
    /// again after the same time.
    public mutating func rescueRan() { isRescued = true }

    /// One round: whether any server answered, and the tunnel's count of
    /// received packets, nil when it cannot be read. Only counts that can be
    /// compared prove a silent tunnel: one that is unread, the first after it
    /// and one that starts anew begin the silence again. They are no sign of
    /// life either, so a used rescue stays used.
    public mutating func round(at now: ContinuousClock.Instant, answered: Bool, received count: UInt64?) -> Step {
        let growth: UInt64? = if let count, let received, count >= received { count - received } else { nil }
        let hasPackets = growth.map { $0 > 0 } ?? false
        received = count
        if answered || hasPackets { isRescued = false }
        if answered { isDegraded = false }
        if answered || lastAnswer == nil { lastAnswer = now }
        if answered || growth != 0 || lastSign == nil { lastSign = now }
        guard let lastAnswer, let lastSign else { return .none }
        if now - lastAnswer >= limits.degraded { isDegraded = true }
        guard isDegraded, now - lastSign >= limits.frozen else { return .none }
        // The same time again, also if no reconnect comes that pauses this.
        self.lastSign = now
        return isRescued ? .end : .reconnect
    }
}
