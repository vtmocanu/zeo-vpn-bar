/// One request from the command-line tool. The operation set is closed: an
/// operation this build does not know is refused, never ignored.
public struct ControlRequest: Equatable, Sendable {
    public enum Operation: String, CaseIterable, Sendable {
        case status
        case logs
        /// Starts an attempt exactly as the menu's Connect does, then streams
        /// state until it is final.
        case connect
        /// Cancels or disconnects exactly as the menu does, then streams
        /// state until it is final.
        case disconnect
        /// Creates one profile exactly as the editor's Save does (PRD #14).
        /// It carries no secret.
        case createProfile
        /// Gives one profile another name and changes nothing else of it
        /// (issue #86).
        case renameProfile
        /// Registers the helper exactly as the Helper page's Install
        /// Helper does, then streams helper states until it is ready, needs
        /// approval, or fails (PRD #17).
        case helperInstall
        /// Removes the helper exactly as Remove Helper does, then streams
        /// until the removal ends (PRD #17).
        case helperRemove
        /// Resumes a paused helper exactly as Resume Helper does, then
        /// answers with its result (PRD #17, issue #31).
        case helperResume
        /// Quits the app exactly as the menu's Quit does, after answering
        /// (PRD #19). The tool then waits for the process to exit.
        case quit
        /// Reads one profile's settings that are not secret, in `profile
        /// add`'s shape (PRD #19). Never a secret, and never whether one is
        /// saved.
        case showProfile
        /// `connect` that names its attempt (PRD #20): the answer opens with
        /// ``ControlResponse/trackedBegin(_:attempt:)``, and the owned
        /// attempt's states and the result carry the same token. A separate
        /// operation, so an app built before it refuses it as unknown before
        /// doing anything.
        case connectTracked
        /// `disconnect` of one named attempt (PRD #20): acts only while that
        /// attempt is the profile's current one, else ends `staleAttempt`
        /// with nothing changed.
        case disconnectAttempt
        /// `quit` only while exactly the named attempt is active, waiting
        /// for a gateway challenge, and nothing else is (PRD #20); else
        /// ``ControlResponse/quitRefused(_:)`` and the app keeps running.
        case quitGuarded

        /// Whether the operation names exactly one profile.
        public var requiresProfile: Bool {
            self == .connect || self == .disconnect || self == .connectTracked || self == .disconnectAttempt
        }

        /// Whether the operation acts on the helper. It takes no field
        /// beyond the envelope.
        public var isHelper: Bool { self == .helperInstall || self == .helperRemove || self == .helperResume }

        /// Whether the request is the envelope alone, with no other field.
        public var isEnvelopeOnly: Bool { isHelper || self == .quit }
    }

    public let operation: Operation
    /// A profile ID or exact display name, for operations that take one.
    public let profile: String?
    /// For `logs`: keep the connection open and stream new lines.
    public let follow: Bool
    /// For `createProfile`, and only for it: the profile to create.
    public let profileSpec: ControlProfileSpec?
    /// For `renameProfile`, and only for it: the new name as typed.
    public let newName: String?
    /// For `status`, and only for it: read the helper afresh before
    /// answering, instead of answering the app's last published reading. It
    /// only reads: nothing is registered, installed or removed.
    public let refresh: Bool
    /// For `disconnectAttempt` and `quitGuarded`, and only for them: the
    /// attempt token the request names.
    public let attempt: String?

    /// Whether the connection stays open after the first answer: a follow,
    /// a connect or disconnect waiting for a final state, or a helper
    /// operation waiting for its result. These share the follower slots.
    public var isStream: Bool { follow || operation.requiresProfile || operation.isHelper }

    public init(
        operation: Operation, profile: String? = nil, follow: Bool = false, profileSpec: ControlProfileSpec? = nil,
        refresh: Bool = false, attempt: String? = nil, newName: String? = nil
    ) {
        self.newName = newName
        self.operation = operation
        self.profile = profile
        self.follow = follow
        self.profileSpec = profileSpec
        self.refresh = refresh
        self.attempt = attempt
    }
}

/// The non-secret settings of a profile to create, exactly as typed: the app
/// validates and normalizes them as the editor does. There is deliberately
/// no password, passphrase or client-certificate field, and a request
/// carrying any key outside this shape is refused.
public struct ControlProfileSpec: Codable, Equatable, Sendable {
    public struct Endpoint: Codable, Equatable, Sendable {
        public let host: String
        /// The port as typed; the editor's default is 443.
        public let port: String

        public init(host: String, port: String) {
            self.host = host
            self.port = port
        }
    }

    public let name: String
    /// `anyConnect` or `globalProtect`, the profile file's tokens.
    public let engineProtocol: String
    /// `portal` or `gateway`, for GlobalProtect.
    public let gpEntry: String?
    /// AnyConnect only.
    public let authGroup: String?
    public let username: String?
    public let endpoints: [Endpoint]
    public let serverPins: [String]

    public init(
        name: String, engineProtocol: String, gpEntry: String? = nil, authGroup: String? = nil,
        username: String? = nil, endpoints: [Endpoint], serverPins: [String]
    ) {
        self.name = name
        self.engineProtocol = engineProtocol
        self.gpEntry = gpEntry
        self.authGroup = authGroup
        self.username = username
        self.endpoints = endpoints
        self.serverPins = serverPins
    }

    /// The JSON keys, for the strict request decoder.
    static let keys: Set<String> = ["name", "engineProtocol", "gpEntry", "authGroup", "username", "endpoints", "serverPins"]
    static let endpointKeys: Set<String> = ["host", "port"]

    /// Whether every field is within the transport ceilings. The tool checks
    /// this before sending; the app refuses a request that is not.
    public var isWithinTransportCeilings: Bool {
        let strings = [name, engineProtocol, gpEntry, authGroup, username].compactMap { $0 }
            + endpoints.flatMap { [$0.host, $0.port] } + serverPins
        return endpoints.count <= ControlContract.maximumSpecEndpoints
            && serverPins.count <= ControlContract.maximumSpecPins
            && strings.allSatisfy { $0.utf8.count <= ControlContract.maximumSpecFieldBytes }
    }
}

/// A created profile.
/// One profile's settings that are not secret, as `zeovpn profile show`
/// reports them: `profile add`'s fields plus the ID. It has no field for a
/// password, certificate, client identity, or whether any is saved.
public struct ControlProfileSettings: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    /// `anyConnect` or `globalProtect`; nil for a profile not yet configured.
    public let engineProtocol: String?
    public let gpEntry: String?
    public let authGroup: String?
    public let username: String?
    public let endpoints: [ControlProfileSpec.Endpoint]
    public let serverPins: [String]

    public init(
        id: String, name: String, engineProtocol: String?, gpEntry: String? = nil, authGroup: String? = nil,
        username: String? = nil, endpoints: [ControlProfileSpec.Endpoint], serverPins: [String]
    ) {
        self.id = id
        self.name = name
        self.engineProtocol = engineProtocol
        self.gpEntry = gpEntry
        self.authGroup = authGroup
        self.username = username
        self.endpoints = endpoints
        self.serverPins = serverPins
    }
}

public struct ControlProfileCreated: Codable, Equatable, Sendable {
    public let id: String
    /// The name as saved, after the editor's normalization.
    public let name: String
    /// Another profile already uses this name, so name selectors for it are
    /// ambiguous; the ID always selects it.
    public let nameShared: Bool

    public init(id: String, name: String, nameShared: Bool) {
        self.id = id
        self.name = name
        self.nameShared = nameShared
    }
}

/// A renamed profile.
public struct ControlProfileRenamed: Codable, Equatable, Sendable {
    public let id: String
    /// The name as saved, after the editor's normalization.
    public let name: String
    /// As in ``ControlProfileCreated/nameShared``.
    public let nameShared: Bool

    public init(id: String, name: String, nameShared: Bool) {
        self.id = id
        self.name = name
        self.nameShared = nameShared
    }
}

/// One field the app refused when creating or renaming a profile, in the editor's
/// wording. The rejected value is never echoed.
public struct ControlFieldError: Codable, Equatable, Sendable {
    /// `name`, `endpoints`, `host`, `port`, `duplicateEndpoint`, `username`,
    /// `authGroup`, `gpEntry`, `serverPins`, `serverPin`, `protocol`.
    public let field: String
    /// The endpoint or pin position, from 0, where the field has one.
    public let index: Int?
    public let message: String

    public init(field: String, index: Int? = nil, message: String) {
        self.field = field
        self.index = index
        self.message = message
    }
}

/// Why the app refused or could not answer a request. Closed values; the
/// tool maps each to its own message and exit status.
public enum ControlErrorCode: String, CaseIterable, Codable, Sendable {
    /// The frame was not a well-formed request.
    case malformedRequest
    /// The request frame was larger than ``ControlContract/maximumRequestBytes``.
    case requestTooLarge
    /// The request named a protocol version this build does not speak.
    case unsupportedVersion
    /// The request named an operation this build does not know.
    case unknownOperation
    /// The app is serving as many connections as it allows.
    case busy
    /// No profile has that ID or display name.
    case unknownProfile
    /// More than one profile has that display name; use the ID.
    case ambiguousProfile
    /// The app has not finished loading its profiles.
    case notReady
    /// The request timed out before it was complete.
    case timedOut
    /// Create, rename: one or more values failed the editor's validation; see
    /// ``ControlError/fieldErrors``. Nothing was written.
    case invalidProfile
    /// Create: the app will not create a profile now (editing is blocked or
    /// the profile limit is reached); ``ControlError/message`` says why.
    /// Nothing was written.
    case profileCreationRefused
    /// Create, rename: saving failed after it may have started, so the
    /// profile may or may not exist, or have the new name.
    case profileSaveFailed
    /// Rename: the app will not rename the profile now;
    /// ``ControlError/message`` says why. Nothing was written.
    case profileRenameRefused
}

/// One profile's runtime state as an action reports it.
public struct ControlStateEvent: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    /// The same machine token as ``ControlProfileStatus/state``.
    public let state: String
    /// The menu's wording for the state.
    public let stateText: String
    public let failureCause: String?
    /// Set while the attempt waits for something only the app can collect,
    /// and distinct per request: `credentials`, `keychain`, or
    /// `challenge-<prompt>` for each gateway prompt. The tool prints its
    /// notice once per distinct value.
    public let inputRequest: String?
    /// State updates dropped because the reader fell behind.
    public let droppedFrames: Int
    /// For `connectTracked` only: the token of the attempt this state
    /// belongs to, set only on a state of the connect's own attempt. Absent
    /// everywhere else, so other answers are unchanged on the wire.
    public let attempt: String?

    public init(
        id: String, name: String, state: String, stateText: String,
        failureCause: String? = nil, inputRequest: String? = nil, droppedFrames: Int = 0, attempt: String? = nil
    ) {
        self.id = id
        self.name = name
        self.state = state
        self.stateText = stateText
        self.failureCause = failureCause
        self.inputRequest = inputRequest
        self.droppedFrames = droppedFrames
        self.attempt = attempt
    }

    func dropping(_ frames: Int) -> ControlStateEvent {
        ControlStateEvent(
            id: id, name: name, state: state, stateText: stateText, failureCause: failureCause,
            inputRequest: inputRequest, droppedFrames: droppedFrames + frames, attempt: attempt
        )
    }
}

/// How a connect or disconnect ended.
public enum ControlActionOutcome: String, CaseIterable, Codable, Sendable {
    /// The requested state was reached: connected for a connect,
    /// disconnected for a disconnect.
    case reached
    /// The attempt failed.
    case failed
    /// Cleanup is still owed.
    case cleanupPending
    /// A connect ended disconnected without connecting, for example
    /// cancelled from the app.
    case endedDisconnected
    /// The app would not start the action; `message` says why, in the
    /// menu's wording.
    case refused
    /// The profile left the catalog while the action waited (deleted in the
    /// app); its own deletion cleanup continues there.
    case deleted
    /// `disconnectAttempt`: the named attempt is not the profile's current
    /// one (it ended, or another replaced it). Nothing was changed.
    case staleAttempt
}

public struct ControlActionResult: Codable, Equatable, Sendable {
    public let outcome: ControlActionOutcome
    public let state: ControlStateEvent
    /// Why the action was refused, or a warning that came with success
    /// (a credential that could not be saved).
    public let message: String?
    /// For `cleanupPending`: what is owed, as `status` reports it.
    public let cleanup: ControlCleanup?
    /// For `connectTracked` only: the token of the attempt the connect asked
    /// for. With `reached` the attempt started and connected; with any
    /// other outcome it names the requested attempt only, which may never
    /// have started (a refusal).
    public let attempt: String?

    public init(
        outcome: ControlActionOutcome, state: ControlStateEvent, message: String? = nil, cleanup: ControlCleanup? = nil,
        attempt: String? = nil
    ) {
        self.outcome = outcome
        self.state = state
        self.message = message
        self.cleanup = cleanup
        self.attempt = attempt
    }
}

/// The app-wide part of a status answer.
public struct ControlAppStatus: Codable, Equatable, Sendable {
    /// `loading`, `ready`, `recovery` or `unreadable`.
    public let store: String
    /// The helper status in the app's own wording.
    public let helperText: String
    /// The helper status as a stable machine token, the same as
    /// ``ControlHelperState/state``. Optional on the wire, so a status from
    /// an app built before it still decodes.
    public let helper: String?
    /// True only when the helper fields come from a read started for this
    /// request (`status --refresh`); absent otherwise, so a plain status is
    /// unchanged on the wire and an app built before `--refresh`, which
    /// ignores the request's flag, is told apart by its absence.
    public let helperFresh: Bool?
    /// The helper's active lease count from the health reply of this
    /// request's fresh read. Sent only on a `status --refresh` answer whose
    /// read ended with the helper ready; absent means unknown, never zero.
    public let helperLeases: Int?
    /// Whether macOS marked this launch of the app as one by the login item.
    /// Absent when the app did not see how it was opened.
    public let openedAtLogin: Bool?

    public init(
        store: String, helperText: String, helper: String? = nil, helperFresh: Bool? = nil, helperLeases: Int? = nil,
        openedAtLogin: Bool? = nil
    ) {
        self.store = store
        self.helperText = helperText
        self.helper = helper
        self.helperFresh = helperFresh
        self.helperLeases = helperLeases
        self.openedAtLogin = openedAtLogin
    }
}

/// The helper's status as a helper operation reports it.
public struct ControlHelperState: Codable, Equatable, Sendable {
    /// A stable machine token: `notIncludedInThisBuild`, `notInstalled`,
    /// `approvalRequired`, `unreachableOrUntrusted`, `notResponding`,
    /// `incompatible`, `unavailable`, `paused`, `ready`, `removing`,
    /// `removalIncomplete` or `removalNeedsAttention`. `notResponding` is a
    /// registered helper that has failed as `unreachableOrUntrusted` past the
    /// app's threshold (issue #29); its text names the manual restart.
    public let state: String
    /// The Helper page's summary for the state.
    public let text: String
    /// For `removalIncomplete`: the profiles whose lease records remain, or
    /// nil when the records could not be read (the text says so).
    public let profiles: [String]?

    public init(state: String, text: String, profiles: [String]? = nil) {
        self.state = state
        self.text = text
        self.profiles = profiles
    }
}

/// How a helper operation ended.
public enum ControlHelperOutcome: String, CaseIterable, Codable, Sendable {
    /// Install: the helper is ready.
    case ready
    /// Remove: the helper was removed.
    case removed
    /// Resume: the helper left its paused mode, or was not paused.
    case resumed
    /// Install: macOS needs the person's approval in System Settings.
    case approvalRequired
    /// The app would not do it now; `message` says why, in its own wording.
    case refused
    /// The operation failed; `message` says how.
    case failed
    /// Remove: the helper finished its cleanup but lease records remain, so
    /// it stays paused.
    case incomplete
    /// The wait ended before a result (the tool's timeout or the app's
    /// waiter lifetime).
    case timedOut
}

public struct ControlHelperResult: Codable, Equatable, Sendable {
    public let outcome: ControlHelperOutcome
    /// The last helper state seen, or nil when none arrived.
    public let helper: ControlHelperState?
    public let message: String?

    public init(outcome: ControlHelperOutcome, helper: ControlHelperState?, message: String? = nil) {
        self.outcome = outcome
        self.helper = helper
        self.message = message
    }
    private enum CodingKeys: String, CodingKey { case outcome, helper, message }

    /// `helper` is always written, as null when no state arrived, so a
    /// script can tell that case apart without checking for the key.
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(outcome, forKey: .outcome)
        try container.encode(helper, forKey: .helper)
        try container.encodeIfPresent(message, forKey: .message)
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        outcome = try container.decode(ControlHelperOutcome.self, forKey: .outcome)
        helper = try container.decodeIfPresent(ControlHelperState.self, forKey: .helper)
        message = try container.decodeIfPresent(String.self, forKey: .message)
    }
}

/// One row of pushed or applied connection settings, as the details view
/// shows it.
public struct ControlSettingRow: Codable, Equatable, Sendable {
    /// `host` (applied to the tunnel interface) or `received` (pushed by the
    /// gateway).
    public let group: String
    public let id: String
    public let title: String
    public let values: [String]

    public init(group: String, id: String, title: String, values: [String]) {
        self.group = group
        self.id = id
        self.title = title
        self.values = values
    }
}

/// The current attempt's scoped DNS, as the helper last reported it.
public struct ControlDNS: Codable, Equatable, Sendable {
    /// The helper's token: `publicationHeld`, `notApplied`, `configured`,
    /// `failed`, `failedCleanupPending` or `cleanupPending`.
    public let state: String
    /// For `publicationHeld`: the reason's token, when the helper gave one.
    public let hold: String?
    /// The state in the app's own wording, as the details view shows it.
    public let text: String
    /// Pushed servers and domains the helper left out, each with its reason.
    public let skipped: [String]
    /// Present only while the app warns that none of the DNS servers in use
    /// answers, in the window's own sentence. An older app never sends it.
    public let warning: String?

    public init(state: String, hold: String? = nil, text: String, skipped: [String] = [], warning: String? = nil) {
        self.state = state
        self.hold = hold
        self.text = text
        self.skipped = skipped
        self.warning = warning
    }
}

/// The current attempt's connection details. Present only while an attempt
/// has reported any.
public struct ControlConnection: Codable, Equatable, Sendable {
    public let interface: String?
    public let reconnecting: Bool
    public let settings: [ControlSettingRow]
    /// The gateway sent more settings than the app keeps.
    public let settingsOverflow: Bool
    /// Absent until the helper reports a DNS state for the attempt.
    public let dns: ControlDNS?

    public init(interface: String?, reconnecting: Bool, settings: [ControlSettingRow], settingsOverflow: Bool, dns: ControlDNS? = nil) {
        self.interface = interface
        self.reconnecting = reconnecting
        self.settings = settings
        self.settingsOverflow = settingsOverflow
        self.dns = dns
    }
}

/// Cleanup still owed for a profile.
public struct ControlCleanup: Codable, Equatable, Sendable {
    /// `leaseRelease` or `profileDeletion`.
    public let scope: String
    public let retryable: Bool
    /// Each outstanding failure in the app's own wording.
    public let failures: [String]

    public init(scope: String, retryable: Bool, failures: [String]) {
        self.scope = scope
        self.retryable = retryable
        self.failures = failures
    }
}

/// One profile's runtime state.
/// An automatic reconnect that is waiting or running.
public struct ControlReconnect: Codable, Equatable, Sendable {
    /// The current try, from 1.
    public let number: Int
    /// The most tries in a row.
    public let limit: Int
    /// Whole seconds until the try starts, rounded up; 0 when it is due and
    /// absent while it runs.
    public let secondsToNext: Int?
    /// In the app's own wording.
    public let text: String

    private enum CodingKeys: String, CodingKey {
        case number = "try"
        case limit, secondsToNext, text
    }

    public init(number: Int, limit: Int, secondsToNext: Int?, text: String) {
        self.number = number
        self.limit = limit
        self.secondsToNext = secondsToNext
        self.text = text
    }
}

public struct ControlProfileStatus: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    /// `openConnect` or `openVPN`.
    public let backend: String
    /// A stable machine token, for example `connected` or `failed`.
    public let state: String
    /// The state in the app's own wording, as the menu shows it.
    public let stateText: String
    /// For `failed`: a stable machine token for the cause.
    public let failureCause: String?
    public let cleanup: ControlCleanup?
    public let connection: ControlConnection?
    /// Present only while an automatic reconnect is waiting or running.
    public let reconnect: ControlReconnect?
    /// Why automatic reconnect stopped, in the app's own wording.
    public let reconnectStopped: String?

    public init(
        id: String,
        name: String,
        backend: String,
        state: String,
        stateText: String,
        failureCause: String? = nil,
        cleanup: ControlCleanup? = nil,
        connection: ControlConnection? = nil,
        reconnect: ControlReconnect? = nil,
        reconnectStopped: String? = nil
    ) {
        self.id = id
        self.name = name
        self.backend = backend
        self.state = state
        self.stateText = stateText
        self.failureCause = failureCause
        self.cleanup = cleanup
        self.connection = connection
        self.reconnect = reconnect
        self.reconnectStopped = reconnectStopped
    }
}

public struct ControlStatus: Codable, Equatable, Sendable {
    public let app: ControlAppStatus
    public let profiles: [ControlProfileStatus]

    public init(app: ControlAppStatus, profiles: [ControlProfileStatus]) {
        self.app = app
        self.profiles = profiles
    }
}

/// The retained diagnostic lines of one profile's current attempt.
public struct ControlProfileLog: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let lines: [String]

    public init(id: String, name: String, lines: [String]) {
        self.id = id
        self.name = name
        self.lines = lines
    }
}

public struct ControlLogs: Codable, Equatable, Sendable {
    public let profiles: [ControlProfileLog]

    public init(profiles: [ControlProfileLog]) {
        self.profiles = profiles
    }
}

/// One streamed `logs --follow` update for one profile.
public struct ControlLogEvent: Codable, Equatable, Sendable {
    public let id: String
    public let name: String
    /// Lines that arrived since the previous event for this profile, oldest
    /// first.
    public let lines: [String]
    /// Lines with an append count that arrived but left the retained window
    /// before this event could carry them. Exact.
    public let skippedLines: Int
    /// Only for a helper that sends no count: its retained window moved past
    /// every line already sent, so an unknown number of helper lines may be
    /// missing before `lines`.
    public let helperLinesMayBeMissing: Bool
    /// Follow frames the app dropped for this connection because the reader
    /// fell behind, since the previous delivered frame.
    public let droppedFrames: Int
    /// The previous attempt's diagnostics ended (the attempt finished or a
    /// new one replaced it); earlier lines belong to it.
    public let attemptEnded: Bool
    /// A new attempt began; `lines` are its first lines.
    public let attemptStarted: Bool

    public init(
        id: String,
        name: String,
        lines: [String],
        skippedLines: Int = 0,
        helperLinesMayBeMissing: Bool = false,
        droppedFrames: Int = 0,
        attemptEnded: Bool = false,
        attemptStarted: Bool = false
    ) {
        self.id = id
        self.name = name
        self.lines = lines
        self.skippedLines = skippedLines
        self.helperLinesMayBeMissing = helperLinesMayBeMissing
        self.droppedFrames = droppedFrames
        self.attemptEnded = attemptEnded
        self.attemptStarted = attemptStarted
    }

    /// The same event with the connection's dropped-frame count attached.
    public func dropping(_ frames: Int) -> ControlLogEvent {
        ControlLogEvent(
            id: id, name: name, lines: lines, skippedLines: skippedLines,
            helperLinesMayBeMissing: helperLinesMayBeMissing, droppedFrames: droppedFrames + frames,
            attemptEnded: attemptEnded, attemptStarted: attemptStarted
        )
    }
}

/// Why the app refused a `quitGuarded`; it keeps running.
public struct ControlQuitRefusal: Codable, Equatable, Sendable {
    public enum Reason: String, CaseIterable, Codable, Sendable {
        /// Another quit is pending, or a helper removal holds the app's
        /// connect gate; nothing was checked.
        case busy
        /// The named attempt is not the only activity: it is not current,
        /// not waiting for a gateway challenge, or another profile has an
        /// attempt or owes cleanup.
        case staleAttempt
    }

    public let reason: Reason
    /// The app's reason, in its own wording.
    public let message: String

    public init(reason: Reason, message: String) {
        self.reason = reason
        self.message = message
    }
}

/// A refusal, with the profile IDs a caller can use instead when the name
/// was ambiguous.
public struct ControlError: Codable, Equatable, Sendable {
    public let code: ControlErrorCode
    public let candidates: [String]
    /// For a create refusal: the app's reason, in its own wording.
    public let message: String?
    /// For ``ControlErrorCode/invalidProfile``: every refused field.
    public let fieldErrors: [ControlFieldError]?

    public init(_ code: ControlErrorCode, candidates: [String] = [], message: String? = nil, fieldErrors: [ControlFieldError]? = nil) {
        self.code = code
        self.candidates = candidates
        self.message = message
        self.fieldErrors = fieldErrors
    }
}

/// Every frame the app sends. A status or logs answer is chunked so no frame
/// grows with the catalog: a begin frame, one frame per profile, then an end
/// frame repeating the count, all taken from one snapshot.
public enum ControlResponse: Equatable, Sendable {
    case statusBegin(ControlAppStatus, profileCount: Int)
    case profileStatus(ControlProfileStatus)
    case logsBegin(profileCount: Int)
    case profileLog(ControlProfileLog)
    /// Closes a status or logs answer. When following, log events follow it.
    case end(profileCount: Int)
    case logEvent(ControlLogEvent)
    /// Opens a connect or disconnect answer with the profile's state when
    /// the action was taken.
    case actionBegin(ControlStateEvent)
    /// Opens a `connectTracked` answer: the profile's state when the action
    /// was taken and the token of the attempt the connect asked for. The
    /// token only names that attempt; an owned state or a `reached` result
    /// shows that it started.
    case trackedBegin(ControlStateEvent, attempt: String)
    /// A later state of that profile.
    case stateEvent(ControlStateEvent)
    /// The final state; the stream then ends with ``followEnd``.
    case actionResult(ControlActionResult)
    /// Ends a follow in order (the app is quitting or stopped the endpoint).
    /// A follow whose connection closes without it ended abnormally.
    case followEnd
    /// The whole answer to a `createProfile`.
    case profileCreated(ControlProfileCreated)
    /// The whole answer to a `renameProfile`.
    case profileRenamed(ControlProfileRenamed)
    /// Opens a helper operation's answer with the helper's status when it
    /// was taken. Sent before the operation awaits anything.
    case helperBegin(ControlHelperState)
    /// A later helper status while the operation waits.
    case helperEvent(ControlHelperState)
    /// The operation's result; the stream then ends with ``followEnd``.
    case helperResult(ControlHelperResult)
    /// The whole answer to a `quit`: the app goes on to quit as its menu's
    /// Quit does once this frame is sent.
    case quitAccepted
    /// The whole answer to a refused `quitGuarded`.
    case quitRefused(ControlQuitRefusal)
    /// The whole answer to a `showProfile`.
    case profileSettings(ControlProfileSettings)
    case error(ControlError)
}
