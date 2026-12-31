import LocalChecks
import Observation
import PrivilegedIPC
import VPNCore
import VPNRuntime

/// Watches the connected VPNs: whether their DNS servers answer and whether
/// their tunnels receive anything. ``TunnelHealth`` decides what follows; this
/// type asks, keeps the time and passes the decision on.
///
/// It looks only while a connection stands undisturbed. Everything else pauses
/// it: a repair by the engine, a Mac without a network, and the first seconds
/// after a sleep.
@MainActor
@Observable
final class HealthMonitor {
    /// What is watched. Another value means another watch.
    struct Subject: Hashable, Sendable {
        let attemptID: AttemptID
        let interfaceName: TunnelInterfaceName
        let servers: [IPAddressLiteral]
        let domain: DNSDomain
    }

    /// How many reconnects an attempt has made because this monitor asked.
    /// Only a higher count proves a rescue: a request can be refused or get
    /// lost, and the engine also repairs its connection by itself.
    struct Requested: Equatable, Sendable {
        let attemptID: AttemptID
        let count: UInt16
    }

    /// One look at a connection.
    struct Reading: Equatable, Sendable {
        let isAnswered: Bool
        let received: UInt64?
        var sent: UInt64?
    }

    struct Dependencies {
        /// Asks once. Nil when not every server could be asked, or when the
        /// tunnel is no longer the same: that says nothing about the VPN.
        var look: @Sendable (Subject) async -> Reading?
        /// Without a network a silent server says nothing about the VPN.
        var isOnline: @MainActor () -> Bool
        /// Only asks. Whether it was done shows in ``Requested``.
        var reconnect: @MainActor (ProfileID, AttemptID) async -> Void
        /// The reconnect helped: something arrives again.
        var recovered: @MainActor (ProfileID, AttemptID) -> Void
        var end: @MainActor (ProfileID, AttemptID) async -> Void
        var now: @MainActor () -> ReconnectClockReading = { .current() }
        /// Tests replace it. Time asleep counts, so a round follows a wake at
        /// once and sees that there was a sleep.
        var sleep: @Sendable (Duration) async throws -> Void = {
            try await Task.sleep(for: $0, clock: .continuous)
        }
    }

    static let interval = Duration.seconds(30)
    static let quietAfterWake = Duration.seconds(30)

    /// The connections whose DNS servers have not answered for a while.
    private(set) var degraded: [ProfileID: AttemptID] = [:]

    @ObservationIgnored private let dependencies: Dependencies
    @ObservationIgnored private var watches: [ProfileID: Watch] = [:]
    /// What was known when the last watch of a profile stopped. The same
    /// attempt can be watched again, and a rescue it used stays used.
    @ObservationIgnored private var kept: [ProfileID: (subject: Subject, known: Known)] = [:]

    private struct Known {
        var health = TunnelHealth()
        /// The last count the helper reported.
        var requestedReconnects: UInt16 = 0
    }

    private final class Watch {
        let subject: Subject
        var known = Known()
        /// Something disturbed the connection since the last round. The first
        /// round after a start only begins to count.
        var isDisturbed = true
        var isRepairing: Bool
        var last: ReconnectClockReading
        var quietUntil: ContinuousClock.Instant?
        var task: Task<Void, Never>?

        init(_ subject: Subject, isRepairing: Bool, now: ReconnectClockReading) {
            (self.subject, self.isRepairing, last) = (subject, isRepairing, now)
        }
    }

    init(_ dependencies: Dependencies) { self.dependencies = dependencies }

    /// Call for every change of a connection. `subject` is nil while there is
    /// no connection, or none whose servers can be asked; `requested` can be
    /// known all the same.
    func connectionChanged(_ profileID: ProfileID, _ subject: Subject?, isRepairing: Bool, requested: Requested?) {
        if let requested { rescued(profileID, requested) }
        guard let subject else { return stop(profileID) }
        if let watch = watches[profileID], watch.subject == subject {
            watch.isRepairing = isRepairing
            if isRepairing { watch.isDisturbed = true }
            return
        }
        stop(profileID)
        let watch = Watch(subject, isRepairing: isRepairing, now: dependencies.now())
        if let kept = kept[profileID], kept.subject.attemptID == subject.attemptID {
            watch.known = kept.known
            if kept.subject.domain != subject.domain || Set(kept.subject.servers) != Set(subject.servers) {
                watch.known.health.questionChanged()
            }
        }
        watches[profileID] = watch
        watch.task = Task { [weak self, sleep = dependencies.sleep] in
            while (try? await sleep(Self.interval)) != nil, !Task.isCancelled {
                guard let self else { return }
                await round(profileID, watch)
            }
        }
    }

    func stopAll() { for profileID in Array(watches.keys) { stop(profileID) } }

    private func stop(_ profileID: ProfileID) {
        guard let watch = watches.removeValue(forKey: profileID) else { return }
        watch.task?.cancel()
        kept[profileID] = (watch.subject, watch.known)
        if degraded[profileID] != nil { degraded[profileID] = nil }
    }

    /// Also after the watch of the attempt stopped.
    private func rescued(_ profileID: ProfileID, _ requested: Requested) {
        func isNew(_ known: inout Known) -> Bool {
            defer { known.requestedReconnects = requested.count }
            guard requested.count > known.requestedReconnects else { return false }
            known.health.rescueRan()
            return true
        }
        if let watch = watches[profileID], watch.subject.attemptID == requested.attemptID {
            // The repair can be over before the app sees it. What was asked
            // and counted before it says nothing about the new connection.
            if isNew(&watch.known) { watch.isDisturbed = true }
        } else if var last = kept[profileID], last.subject.attemptID == requested.attemptID {
            _ = isNew(&last.known)
            kept[profileID] = last
        }
    }

    private func round(_ profileID: ProfileID, _ watch: Watch) async {
        guard isQuiet(watch) else { return watch.known.health.pause() }
        watch.known.health.willAsk(watch.subject.servers.count)
        let reading = await dependencies.look(watch.subject)
        // The answer can come after the end of what was asked about, and a
        // disturbance during the wait makes the silence worthless.
        guard watches[profileID] === watch, !Task.isCancelled else { return }
        guard isQuiet(watch), let reading else { return watch.known.health.pause() }
        let attemptID = watch.subject.attemptID
        let wasRescued = watch.known.health.isRescued
        let step = watch.known.health.round(at: watch.last.continuous, answered: reading.isAnswered, received: reading.received,
                                             sent: reading.sent)
        let shown = watch.known.health.isDegraded ? attemptID : nil
        if degraded[profileID] != shown { degraded[profileID] = shown }
        if wasRescued, !watch.known.health.isRescued {
            dependencies.recovered(profileID, attemptID)
        }
        switch step {
        case .none: break
        case .reconnect:
            await dependencies.reconnect(profileID, attemptID)
        case .end: await dependencies.end(profileID, attemptID)
        }
    }

    /// Whether the connection was left alone since the last call.
    private func isQuiet(_ watch: Watch) -> Bool {
        let now = dependencies.now()
        if watch.last.slept(until: now) { watch.quietUntil = now.continuous + Self.quietAfterWake }
        watch.last = now
        if let until = watch.quietUntil, now.continuous >= until { watch.quietUntil = nil }
        defer { watch.isDisturbed = false }
        return !watch.isDisturbed && !watch.isRepairing && watch.quietUntil == nil && dependencies.isOnline()
    }
}
