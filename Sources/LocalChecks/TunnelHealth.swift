/// Judges one connection from what its DNS servers answer and what its tunnel
/// receives (PRD #4, M6). It holds no clock and no socket: the caller asks the
/// servers, reads the count of received packets, and tells the time.
///
/// Silent servers alone only degrade the connection. The rescue needs a tunnel
/// that receives nothing either, and servers that answered before: an idle tunnel
/// receives nothing, and servers that never answer such a question prove nothing.
/// The end also needs somebody who uses the tunnel in vain. An idle one whose
/// servers are only down is reconnected once and then left alone.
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

    /// About ten minutes. Without a limit, a VPN that was up for a day
    /// would need thousands of packets before use of it shows.
    private static let lateRounds: UInt64 = 20

    private let limits: Limits
    /// The last answer, or when counting began.
    private var lastAnswer: ContinuousClock.Instant?
    /// The last answer or packet, or when counting began.
    private var lastSign: ContinuousClock.Instant?
    private var received: UInt64?
    private var sent: UInt64?
    /// The count of sent packets from which use is looked for.
    private var countedFrom: UInt64?
    /// The questions that can still be among the packets counted from there:
    /// all since the last round with an answer, and at most ``lateRounds``
    /// rounds of them up to that one.
    private var unanswered: UInt64 = 0
    /// The most in one round: the number of servers can change.
    private var mostQuestions: UInt64 = 0
    /// When something else than the questions was first sent after the last sign
    /// of life or the rescue, as far as the counts tell.
    private var usedSince: ContinuousClock.Instant?
    /// One of the servers has answered in this connection, also before a
    /// reconnect. Without that, silence only degrades.
    private var hasAnswered = false
    /// The one rescue has run, and nothing has come since.
    public private(set) var isRescued = false
    /// No server has answered for a while. A detail of the connection, not a
    /// state of it.
    public private(set) var isDegraded = false

    public init(limits: Limits = Limits()) { self.limits = limits }

    /// Nothing can be said now: the connection is being made or repaired, the
    /// Mac has just woken, there is no network, or the way to the servers is
    /// out. Counting starts anew at the next round. A used rescue stays used.
    public mutating func pause() { (lastAnswer, lastSign, received, sent, countedFrom, usedSince) = (nil, nil, nil, nil, nil, nil) }

    /// The reconnect that was asked for has begun. Without this the end never
    /// follows: a reconnect that nobody made has not failed, and is asked for
    /// again after the same time.
    public mutating func rescueRan() { (isRescued, countedFrom, usedSince) = (true, sent, nil) }

    /// The question is another one now, or other servers get it, and that one
    /// has not been answered yet.
    public mutating func questionChanged() { hasAnswered = false }

    /// Call before each round's questions are sent, also if the round is then
    /// given up.
    public mutating func willAsk(_ questions: Int) {
        mostQuestions = max(mostQuestions, UInt64(questions))
        unanswered += UInt64(questions)
    }

    /// One round: whether any server answered, and the tunnel's count of
    /// received packets, nil when it cannot be read. Only counts that can be
    /// compared prove a silent tunnel: one that is unread, the first after it
    /// and one that starts anew begin the silence again. They are no sign of
    /// life either, so a used rescue stays used. `sent` counts the packets that
    /// left through the tunnel, with the questions.
    public mutating func round(at now: ContinuousClock.Instant, answered: Bool, received count: UInt64?, sent newSent: UInt64?) -> Step {
        let growth: UInt64? = if let count, let received, count >= received { count - received } else { nil }
        let hasPackets = growth.map { $0 > 0 } ?? false
        received = count
        noteSent(newSent, at: now)
        if answered || hasPackets { (countedFrom, usedSince) = (sent, nil) }
        // The answer does not show that earlier questions have left: a filter
        // on this Mac can hold one back. So some stay in the allowance.
        if answered { unanswered = min(unanswered, mostQuestions * Self.lateRounds) }
        if answered || hasPackets { isRescued = false }
        if answered {
            hasAnswered = true
            isDegraded = false
        }
        if answered || lastAnswer == nil { lastAnswer = now }
        if answered || growth != 0 || lastSign == nil { lastSign = now }
        guard let lastAnswer, let lastSign else { return .none }
        if now - lastAnswer >= limits.degraded { isDegraded = true }
        guard hasAnswered, isDegraded, now - lastSign >= limits.frozen else { return .none }
        if isRescued {
            // What was sent just now may still get its answer.
            guard let usedSince, now - usedSince >= limits.degraded else { return .none }
        }
        // The same time again, also if no reconnect comes that pauses this.
        self.lastSign = now
        return isRescued ? .end : .reconnect
    }

    /// Use is only what no question can explain: more packets since the last
    /// sign of life, the rescue or a gap in the count than questions that can
    /// be among them. A question can wait and be counted much later. In doubt this says too little.
    private mutating func noteSent(_ count: UInt64?, at now: ContinuousClock.Instant) {
        if let count, let sent, let countedFrom, count >= sent {
            if count - countedFrom > unanswered, usedSince == nil { usedSince = now }
        } else {
            (countedFrom, usedSince) = (count, nil)
        }
        sent = count
    }
}
