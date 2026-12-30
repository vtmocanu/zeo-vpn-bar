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
        /// Then see ``next``, and call ``gathered()``.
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
        /// The connection that was lost, until there is another.
        var lost: AttemptID?
        /// The sound for it waits, in case it comes back soon.
        var isWaiting = false
        /// macOS took the sound for it.
        var wasTold = false
        /// The attempt that the user ended. What it reports later is no loss.
        var endedByUser: AttemptID?
        /// The attempt whose end made automatic reconnect give up.
        var gaveUpAfter: AttemptID?
    }

    /// One sound to play, with the losses it tells of.
    struct Cue: Equatable, Sendable {
        let sound: VPNSound
        let losses: [ProfileID: AttemptID]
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
        let isNews = attemptID != record.automaticAttempt || record.wasTold
        record.connectedAttempt = attemptID
        records[profileID] = record
        forgetDrop(profileID)
        return isNews ? add(.connected, profileID) : nil
    }

    /// Call with every end report. Only the newest attempt's counts.
    mutating func attemptEnded(_ profileID: ProfileID, _ report: AttemptEndReport) -> Wait? {
        guard let record = records[profileID], record.newestAttempt == report.attemptID else { return nil }
        if due[profileID] == .connected { due[profileID] = nil }
        guard let cause = report.cause, !NotificationPlanner.followsUserRequest(cause), record.endedByUser != report.attemptID else {
            forgetDrop(profileID)
            return nil
        }
        guard report.reachedConnected, record.gaveUpAfter != report.attemptID, !isSilent else { return nil }
        records[profileID]?.lost = report.attemptID
        records[profileID]?.isWaiting = true
        records[profileID]?.wasTold = false
        return .drop(profileID, report.attemptID)
    }

    /// The connection has been gone for a while. Nothing if it came back.
    mutating func dropHeld(_ profileID: ProfileID, _ attemptID: AttemptID) -> Wait? {
        guard let record = records[profileID], record.isWaiting, record.lost == attemptID else { return nil }
        return tellDrop(profileID)
    }

    /// Call when automatic reconnect gives up after at least one try, before
    /// the end report that made it stop, if there is one.
    mutating func reconnectGaveUp(_ profileID: ProfileID) -> Wait? {
        guard let record = records[profileID] else { return nil }
        records[profileID]?.gaveUpAfter = record.newestAttempt
        if record.lost == nil { records[profileID]?.lost = record.newestAttempt }
        return tellDrop(profileID)
    }

    /// The user wants this profile down, or only this attempt if it is still
    /// the newest.
    mutating func userDisconnected(_ profileID: ProfileID, only attemptID: AttemptID? = nil) {
        guard let newest = records[profileID]?.newestAttempt, attemptID == nil || attemptID == newest else { return }
        records[profileID]?.endedByUser = newest
        forgetDrop(profileID)
        due[profileID] = nil
    }

    /// Sounds of almost the same moment make one, and a loss matters more than
    /// a connection.
    var next: VPNSound? {
        let wanted = due.values.filter { settings?.allows($0) == true }
        return wanted.contains(.dropped) ? .dropped : wanted.first
    }

    /// Call right before macOS gets the sound, with nothing to wait for in
    /// between: until then, events still take it back. Those that come later
    /// make a new one.
    mutating func gathered() -> Cue? {
        defer { (isGathering, due) = (false, [:]) }
        guard let sound = next else { return nil }
        let losses = sound == .dropped ? records.filter { due[$0.key] == .dropped }.compactMapValues(\.lost) : [:]
        return Cue(sound: sound, losses: losses)
    }

    /// Call when macOS took it. Only then does a connection that automatic
    /// reconnect restores sound too.
    mutating func wasPlayed(_ cue: Cue) {
        for (profileID, lost) in cue.losses where records[profileID]?.lost == lost { records[profileID]?.wasTold = true }
    }

    /// While silent, nothing is due, and nothing of that time is told later.
    mutating func setSilent(_ value: Bool) {
        isSilent = value
        for profileID in records.keys { forgetDrop(profileID) }
        due = [:]
    }

    // MARK: Parts

    private mutating func forgetDrop(_ profileID: ProfileID) {
        records[profileID]?.lost = nil
        records[profileID]?.isWaiting = false
        records[profileID]?.wasTold = false
        if due[profileID] == .dropped { due[profileID] = nil }
    }

    private mutating func tellDrop(_ profileID: ProfileID) -> Wait? {
        records[profileID]?.isWaiting = false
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
    /// Returns whether macOS plays one now. It gets a way to look at what is
    /// due, because that can change while it waits.
    private let isReady: @MainActor (_ next: @MainActor () -> VPNSound?) async -> Bool
    /// Returns whether macOS took it.
    private let play: @MainActor (VPNSound) async -> Bool
    /// How long a lost connection can take to come back in silence. Time
    /// asleep does not count. Tests replace both.
    var untilDropHeld: @Sendable () async throws -> Void = { try await Task.sleep(for: .seconds(5), clock: .suspending) }
    var untilGathered: @Sendable () async throws -> Void = { try await Task.sleep(for: .seconds(1), clock: .suspending) }

    /// The newest wait, with what follows it.
    private(set) var lastWait: Task<Void, Never>?

    init(isReady: @escaping @MainActor (_ next: @MainActor () -> VPNSound?) async -> Bool, play: @escaping @MainActor (VPNSound) async -> Bool) {
        (self.isReady, self.play) = (isReady, play)
    }

    /// Applies one event to the planner, and waits if it asks for that.
    func handle(_ event: (inout SoundPlanner) -> SoundPlanner.Wait?) {
        guard let wait = event(&planner) else { return }
        lastWait = Task {
            switch wait {
            case .drop(let profileID, let attemptID):
                guard (try? await untilDropHeld()) != nil else { return }
                handle { $0.dropHeld(profileID, attemptID) }
            case .gathering:
                try? await untilGathered()
                let ready = await isReady { planner.next }
                guard let cue = planner.gathered(), ready else { return }
                if await play(cue.sound) { planner.wasPlayed(cue) }
            }
        }
    }

    /// For an event that never makes one wait.
    func note(_ event: (inout SoundPlanner) -> Void) { event(&planner) }
}
