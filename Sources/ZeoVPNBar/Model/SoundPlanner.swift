import VPNCore
import VPNRuntime

/// The sounds the app has. Which ones macOS plays for them is up to
/// ``NotificationDelivery``.
enum VPNSound: Equatable, Sendable {
    case dropped
    case connected
}

/// Decides when a sound is due. It hears of the same events as
/// ``NotificationPlanner`` and is apart from it: a page in sight or an option
/// that keeps a notification back says nothing about a sound.
struct SoundPlanner {
    struct Settings: Equatable, Sendable {
        var dropped = true
        var connected = true

        func allows(_ sound: VPNSound) -> Bool {
            switch sound {
            case .dropped: dropped
            case .connected: connected
            }
        }
    }

    /// What the caller has to wait for.
    enum Wait: Equatable, Sendable {
        /// Then call ``dropHeld(_:_:)`` with the connection that was lost.
        case drop(ProfileID, AttemptID)
        /// Then call ``gathered()``.
        case gathering
    }

    private struct Record {
        /// Kept after the attempt ended: a late report of an older one must
        /// not count.
        var newestAttempt: AttemptID?
        /// The attempt that automatic reconnect started last.
        var automaticAttempt: AttemptID?
        /// The connection that was counted last.
        var connectedAttempt: AttemptID?
        /// The lost connection whose sound waits, in case it comes back soon.
        var waitingDrop: AttemptID?
        /// The connection is lost and its sound was due.
        var dropWasTold = false
        /// The attempt whose end made automatic reconnect give up.
        var gaveUpAfter: AttemptID?
    }

    /// Nil until the preferences were read: the user can have turned both off.
    var settings: Settings?
    private var known: Set<ProfileID> = []
    private var records: [ProfileID: Record] = [:]
    /// Those of almost the same moment, which make one sound.
    private var due: [ProfileID: VPNSound] = [:]
    private var isGathering = false
    /// Examples are shown, or the app quits.
    private var isSilent = false

    // MARK: Events

    /// The profiles that exist. The others are forgotten.
    mutating func profilesChanged(_ profiles: Set<ProfileID>) {
        known = profiles
        records = records.filter { profiles.contains($0.key) }
        due = due.filter { profiles.contains($0.key) }
    }

    /// Call before automatic reconnect starts this attempt.
    mutating func automaticTryWillStart(_ profileID: ProfileID, _ attemptID: AttemptID) {
        guard known.contains(profileID) else { return }
        records[profileID, default: Record()].automaticAttempt = attemptID
    }

    /// Call for every runtime state.
    mutating func stateChanged(_ profileID: ProfileID, _ state: ProfileRuntimeState) -> Wait? {
        guard known.contains(profileID) else { return nil }
        if let attemptID = state.attemptID, attemptID != records[profileID]?.newestAttempt {
            records[profileID, default: Record()].newestAttempt = attemptID
            // The user's own Connect: the loss before it is history.
            if attemptID != records[profileID]?.automaticAttempt { forgetDrop(profileID) }
        }
        guard state.isConnected, let attemptID = state.attemptID else {
            if due[profileID] == .connected { due[profileID] = nil }
            return nil
        }
        guard var record = records[profileID], record.connectedAttempt != attemptID else { return nil }
        // A loss that nobody was told of has ended without a sound.
        let isNews = attemptID != record.automaticAttempt || (record.dropWasTold && due[profileID] == nil)
        record.connectedAttempt = attemptID
        records[profileID] = record
        forgetDrop(profileID)
        return isNews ? add(.connected, profileID) : nil
    }

    /// Call with every end report. Only the newest attempt's counts.
    mutating func attemptEnded(_ profileID: ProfileID, _ report: AttemptEndReport) -> Wait? {
        guard let record = records[profileID], record.newestAttempt == report.attemptID else { return nil }
        if due[profileID] == .connected { due[profileID] = nil }
        guard let cause = report.cause, !NotificationPlanner.followsUserRequest(cause) else {
            forgetDrop(profileID)
            return nil
        }
        guard report.reachedConnected, record.gaveUpAfter != report.attemptID, !isSilent else { return nil }
        records[profileID]?.waitingDrop = report.attemptID
        return .drop(profileID, report.attemptID)
    }

    /// The connection has been gone for a while. Nothing if it came back.
    mutating func dropHeld(_ profileID: ProfileID, _ attemptID: AttemptID) -> Wait? {
        guard records[profileID]?.waitingDrop == attemptID else { return nil }
        return tellDrop(profileID)
    }

    /// Call when automatic reconnect gives up after at least one try, before
    /// the end report that made it stop, if there is one.
    mutating func reconnectGaveUp(_ profileID: ProfileID) -> Wait? {
        guard let record = records[profileID] else { return nil }
        records[profileID]?.gaveUpAfter = record.newestAttempt
        return tellDrop(profileID)
    }

    /// The user wants this profile down.
    mutating func userDisconnected(_ profileID: ProfileID) {
        forgetDrop(profileID)
        due[profileID] = nil
    }

    /// Sounds of almost the same moment have come together: one is played, and
    /// a loss matters more than a connection.
    mutating func gathered() -> VPNSound? {
        defer { (isGathering, due) = (false, [:]) }
        let wanted = due.values.filter { settings?.allows($0) == true }
        return wanted.contains(.dropped) ? .dropped : wanted.first
    }

    /// While silent, nothing is due, and nothing of that time is told later.
    mutating func setSilent(_ value: Bool) {
        isSilent = value
        for profileID in records.keys { forgetDrop(profileID) }
        due = [:]
    }

    // MARK: Parts

    private mutating func forgetDrop(_ profileID: ProfileID) {
        records[profileID]?.waitingDrop = nil
        records[profileID]?.dropWasTold = false
        if due[profileID] == .dropped { due[profileID] = nil }
    }

    private mutating func tellDrop(_ profileID: ProfileID) -> Wait? {
        records[profileID]?.waitingDrop = nil
        guard !isSilent, settings?.dropped == true else { return nil }
        records[profileID]?.dropWasTold = true
        return add(.dropped, profileID)
    }

    private mutating func add(_ sound: VPNSound, _ profileID: ProfileID) -> Wait? {
        guard !isSilent, settings?.allows(sound) == true else { return nil }
        due[profileID] = sound
        guard !isGathering else { return nil }
        isGathering = true
        return .gathering
    }
}

/// Waits for what ``SoundPlanner`` waits for, and has the sounds played.
@MainActor
final class SoundDispatcher {
    private var planner = SoundPlanner()
    private let play: @MainActor (VPNSound) async -> Void
    /// How long a lost connection can take to come back in silence. Time
    /// asleep does not count. Tests replace both.
    var untilDropHeld: @Sendable () async throws -> Void = { try await Task.sleep(for: .seconds(5), clock: .suspending) }
    var untilGathered: @Sendable () async throws -> Void = { try await Task.sleep(for: .seconds(1), clock: .suspending) }

    init(play: @escaping @MainActor (VPNSound) async -> Void) { self.play = play }

    /// Applies one event to the planner, and waits if it asks for that.
    func handle(_ event: (inout SoundPlanner) -> SoundPlanner.Wait?) {
        guard let wait = event(&planner) else { return }
        Task {
            switch wait {
            case .drop(let profileID, let attemptID):
                guard (try? await untilDropHeld()) != nil else { return }
                handle { $0.dropHeld(profileID, attemptID) }
            case .gathering:
                try? await untilGathered()
                if let sound = planner.gathered() { await play(sound) }
            }
        }
    }

    /// For an event that never makes one wait.
    func note(_ event: (inout SoundPlanner) -> Void) { event(&planner) }
}
