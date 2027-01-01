import Foundation

/// The requests of one connection, as the gate counts them.
///
/// A request counts until it has been handled and its reply has left, or until
/// the connection has ended: then nobody waits for the reply. The gate's lock is
/// never taken while this one is held.
final class ConnectionRequests: @unchecked Sendable {
    private let gate: OpenRequestGate
    private let lock = NSLock()
    /// Handled, but the reply may still be on its way.
    private var unsent: [ObjectIdentifier: OpenRequestGate.Entry] = [:]
    private var hasEnded = false

    init(gate: OpenRequestGate) { self.gate = gate }

    /// Nil only when the helper is ending.
    func begin() -> OpenRequestGate.Entry? { gate.enter() }

    /// The request has been handled and its reply was handed to the connection.
    func answered(_ entry: OpenRequestGate.Entry) {
        let isOver = lock.withLock {
            if !hasEnded { unsent[ObjectIdentifier(entry)] = entry }
            return hasEnded
        }
        if isOver { entry.leave() }
    }

    func sent(_ entry: OpenRequestGate.Entry) {
        _ = lock.withLock { unsent.removeValue(forKey: ObjectIdentifier(entry)) }
        entry.leave()
    }

    /// A request that is still being handled goes on counting until it is
    /// answered.
    func connectionEnded() {
        let left = lock.withLock {
            hasEnded = true
            defer { unsent = [:] }
            return Array(unsent.values)
        }
        for entry in left { entry.leave() }
    }
}
