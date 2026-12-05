import Darwin
import Foundation
import OpenConnectRunnerTestSupport

/// What the one-time setup runs: the `zeovpn` tool, the fixture, and the
/// person at the terminal. Production uses ``LiveSetupProcessTools``; tests
/// use stubs that record every call. Every wait is bounded: a child that does
/// not finish in time is stopped and reaped, and a child that cannot be
/// reaped is reported, never waited on forever.
public protocol LiveSetupTools: AnyObject {
    /// Runs `zeovpn` with these arguments, reading at most
    /// ``LiveSetupLimits/maximumOutputBytes`` of its output, for at most
    /// `milliseconds`.
    func zeovpn(_ arguments: [String], milliseconds: Int64) -> LiveToolResult
    /// Starts `zeovpn` in the background (a connect that waits).
    func startZeovpn(_ arguments: [String]) -> any LiveBackgroundTool
    /// Starts the fixture on the state directory and returns each slot's pin
    /// from its readiness lines. On any failure after launch the fixture has
    /// already been stopped and reaped, or `cleanedUp` says it could not be.
    func startFixture(stateDirectory: String) -> LiveFixtureStart
    /// Stops the fixture; false when it could not be reaped.
    func stopFixture() -> Bool
    /// One line for the person, on the error stream.
    func tell(_ text: String)
    func pause(milliseconds: Int64)
    /// Monotonic milliseconds.
    func now() -> Int64
}

public struct LiveToolResult: Sendable, Equatable {
    public enum Ending: Sendable, Equatable {
        case exited(Int32)
        /// It did not finish in time, or wrote more than the bound; it was
        /// stopped.
        case stopped
        /// It was stopped but could not be reaped.
        case notReaped
    }

    public let ending: Ending
    public let output: String

    public init(_ ending: Ending, output: String = "") {
        self.ending = ending
        self.output = output
    }

    public init(exit: Int32, output: String) { self.init(.exited(exit), output: output) }

    public var exit: Int32? {
        if case .exited(let code) = ending { return code }
        return nil
    }
}

public protocol LiveBackgroundTool: AnyObject {
    /// The exit status once it has exited, nil while it runs.
    func exitStatus() -> Int32?
    /// The lines it has written to its error stream so far (bounded).
    func errorLines() -> [String]
    /// Stops it (it never cancels the app's attempt) and reaps it; false when
    /// it could not be reaped.
    func stop() -> Bool
}

public enum LiveFixtureStart: Sendable, Equatable {
    case ready([String: String])
    case failed(reason: String, cleanedUp: Bool)
}

/// How long each wait in the setup may take. Tests shorten them.
public struct LiveSetupLimits: Sendable {
    /// A check of one saved password, with no input from the person.
    public var checkMilliseconds: Int64 = 60_000
    /// The person's entries in the app, for the whole run.
    public var promptMilliseconds: Int64 = 600_000
    /// One `zeovpn` call that does not wait for an attempt.
    public var callMilliseconds: Int64 = 30_000
    /// A cancelled connect's exit, after its disconnect.
    public var cleanupMilliseconds: Int64 = 10_000
    public var pollMilliseconds: Int64 = 500
    /// Checks of one slot's saved password; each after the first follows an
    /// entry by the person.
    public var checksPerSlot = 3
    /// One `zeovpn` call's output (the app's largest answer is 1 MiB).
    public static let maximumOutputBytes = 2 * 1024 * 1024
    public init() {}
    public static let production = LiveSetupLimits()
}

/// The setup's exit statuses.
public enum LiveSetupExit: Int32, Sendable {
    case done = 0
    case failed = 1
    /// The person did not finish an entry in time; a rerun resumes.
    case entryNotFinished = 3
    /// Something the setup started may still be running: a child process it
    /// could not reap, or an attempt in the app it could not cancel.
    case cleanupFailed = 4
    /// Another setup holds the lock.
    case busy = 75
}

/// `Scripts/setup-live-fixtures`: creates or adopts the two fixture
/// profiles, then makes sure each has its password saved. Every step is
/// worked out from what exists, so an interrupted run resumes. It never edits
/// or deletes a profile, and it never handles a password: the person types
/// it in the app.
public final class LiveSetup {
    public struct Slot: Sendable {
        public let configuration: LiveSlotConfiguration
        public let profileName: String
        public let stateKey: String
    }

    public static let slots = [
        Slot(configuration: .slotA, profileName: "Fixture Gateway A", stateKey: "profileA"),
        Slot(configuration: .slotB, profileName: "Fixture Gateway B", stateKey: "profileB"),
    ]
    static let lockName = "setup.lock"
    static let stateName = "setup-state.json"
    static let maximumStateBytes = 4_096

    private let tools: any LiveSetupTools
    private let limits: LiveSetupLimits
    private let owner: uid_t
    private var promptDeadline: Int64?
    /// What the setup could not clean up, for the person; any entry makes the
    /// exit status 4.
    private var leftovers: [String] = []

    public init(tools: any LiveSetupTools, limits: LiveSetupLimits = .production, owner: uid_t = getuid()) {
        self.tools = tools
        self.limits = limits
        self.owner = owner
    }

    /// The whole setup. The lock comes first: a second setup exits 75 before
    /// it starts the fixture, reads the state or calls `zeovpn`.
    public func run(stateDirectory path: String) -> LiveSetupExit {
        let directory: LiveStateDirectory
        do {
            if path.hasPrefix("/"), mkdir(path, 0o700) != 0, errno != EEXIST {
                return fail("the fixture state directory could not be created.")
            }
            directory = try LiveStateDirectory(path: path, owner: owner)
        } catch {
            return fail("the fixture state directory must be an absolute path to a directory you own with mode 0700.")
        }
        let lock: Int32
        switch Self.takeLock(in: directory, owner: owner) {
        case .held(let descriptor): lock = descriptor
        case .busy:
            tools.tell("setup-live-fixtures: another setup is running.")
            return .busy
        case .refused: return fail("the setup lock file is not a private regular file.")
        }
        defer { Self.releaseLock(lock) }
        let outcome = locked(directory: directory, path: path)
        guard leftovers.isEmpty else {
            for leftover in leftovers { tools.tell("setup-live-fixtures: cleanup failed: " + leftover) }
            return .cleanupFailed
        }
        return outcome
    }

    private func locked(directory: LiveStateDirectory, path: String) -> LiveSetupExit {
        var state: [String: String]
        switch Self.readState(in: directory, owner: owner) {
        case .read(let read): state = read
        case .refused(let reason): return fail(reason)
        }
        guard call(["status", "--json"]).exit == 0 else {
            return fail("zeovpn status failed; start Zeo VPN Bar and try again.")
        }
        let pins: [String: String]
        switch tools.startFixture(stateDirectory: path) {
        case .ready(let read): pins = read
        case .failed(let reason, let cleanedUp):
            if !cleanedUp { leftovers.append("the fixture process could not be stopped.") }
            return fail("the fixture did not start (" + reason + ").")
        }
        defer {
            if !tools.stopFixture() { leftovers.append("the fixture process could not be stopped.") }
        }

        var ids: [String: String] = [:]
        for slot in Self.slots {
            guard let pin = pins[slot.configuration.name] else { return fail("the fixture reported no pin for slot " + slot.configuration.name + ".") }
            switch profile(for: slot, pin: pin, recorded: state[slot.stateKey]) {
            case .stop(let reason): return fail(reason)
            case .found(let found):
                ids[slot.stateKey] = found.id
                if found.record {
                    state[slot.stateKey] = found.id
                    guard Self.writeState(state, in: directory) else { return fail("the setup state could not be written.") }
                }
            }
        }
        for slot in Self.slots {
            guard let id = ids[slot.stateKey] else { return .failed }
            let outcome = savedPassword(for: slot, id: id)
            guard outcome == .done else { return outcome }
        }
        tools.tell("setup-live-fixtures: both fixture profiles are ready.")
        return .done
    }

    /// A bounded `zeovpn` call; a child that could not be reaped is recorded.
    private func call(_ arguments: [String]) -> LiveToolResult {
        let result = tools.zeovpn(arguments, milliseconds: limits.callMilliseconds)
        if result.ending == .notReaped { leftovers.append("a zeovpn process did not exit.") }
        return result
    }

    private func fail(_ reason: String) -> LiveSetupExit {
        tools.tell("setup-live-fixtures: " + reason)
        return .failed
    }

    // MARK: Profiles

    struct Settings: Decodable, Equatable {
        struct Endpoint: Decodable, Equatable {
            let host: String
            let port: String
        }

        let id: String
        let name: String
        let engineProtocol: String?
        let gpEntry: String?
        let authGroup: String?
        let username: String?
        let endpoints: [Endpoint]
        let serverPins: [String]
    }

    /// The fields that differ from the slot's expected profile, by name.
    static func differences(_ settings: Settings, slot: Slot, pin: String, host: String) -> [String] {
        var out: [String] = []
        if settings.name != slot.profileName { out.append("name") }
        if settings.engineProtocol != "anyConnect" { out.append("protocol") }
        if settings.gpEntry != nil { out.append("gp-entry") }
        if settings.authGroup != nil { out.append("group") }
        if settings.username != slot.configuration.username { out.append("username") }
        if settings.endpoints != [Settings.Endpoint(host: host, port: String(slot.configuration.port))] { out.append("endpoint") }
        if settings.serverPins != [pin] { out.append("pin") }
        return out
    }

    private struct Found {
        let id: String
        let record: Bool
    }

    private enum ProfileOutcome {
        case found(Found)
        case stop(String)
    }

    private func profile(for slot: Slot, pin: String, recorded: String?) -> ProfileOutcome {
        let host = Self.loopbackHost()
        let label = "\"" + slot.profileName + "\""
        if let recorded {
            let shown = call(["profile", "show", "--json", "--", recorded])
            if shown.exit == 65 {
                return .stop("the recorded profile for " + label + " no longer exists. Remove "
                                + Self.stateName + " from the fixture state directory to create it again.")
            }
            guard shown.exit == 0, let settings = Self.decode(Settings.self, shown.output), settings.id == recorded else {
                return .stop("zeovpn profile show failed for " + label + ".")
            }
            let differing = Self.differences(settings, slot: slot, pin: pin, host: host)
            guard differing.isEmpty else {
                return .stop("the recorded profile " + label + " differs in: " + differing.joined(separator: ", ")
                                + ". Nothing was changed; fix or delete it in the app.")
            }
            return .found(Found(id: recorded, record: false))
        }
        // An earlier run may have created the profile and stopped before
        // recording it: adopt a single exact match, never anything else.
        struct Listed: Decodable {
            struct Profile: Decodable { let id: String; let name: String }
            let profiles: [Profile]
        }
        let status = call(["status", "--json"])
        guard status.exit == 0, let listed = Self.decode(Listed.self, status.output) else {
            return .stop("zeovpn status failed.")
        }
        let named = listed.profiles.filter { $0.name == slot.profileName }
        if named.count > 1 {
            return .stop("more than one profile is named " + label + " (" + named.map(\.id).joined(separator: ", ")
                            + "). Nothing was created; rename or delete the extra ones in the app.")
        }
        if let existing = named.first {
            let shown = call(["profile", "show", "--json", "--", existing.id])
            guard shown.exit == 0, let settings = Self.decode(Settings.self, shown.output), settings.id == existing.id else {
                return .stop("zeovpn profile show failed for " + label + ".")
            }
            let differing = Self.differences(settings, slot: slot, pin: pin, host: host)
            guard differing.isEmpty else {
                return .stop("a profile named " + label + " (" + existing.id + ") differs in: "
                                + differing.joined(separator: ", ") + ". Nothing was created; rename or delete it in the app.")
            }
            return .found(Found(id: existing.id, record: true))
        }
        struct Created: Decodable { let id: String }
        let endpoint: String = host + ":" + String(slot.configuration.port)
        var arguments: [String] = ["profile", "add", "--json", "--protocol", "anyconnect", "--endpoint", endpoint]
        arguments += ["--username", slot.configuration.username, "--pin", pin, "--", slot.profileName]
        let added = call(arguments)
        guard added.exit == 0, let created = Self.decode(Created.self, added.output) else {
            return .stop("zeovpn profile add failed for " + label + ".")
        }
        return .found(Found(id: created.id, record: true))
    }

    // MARK: Saved passwords

    private enum Check {
        case saved
        /// Setup's own attempt waits for the password; it is left running for
        /// the person to answer.
        case notSaved(any LiveBackgroundTool)
        case failed(String)
    }

    /// Slot A is saved when setup's own connect succeeds with no input; slot
    /// B when setup's own attempt reaches the challenge with no input (it
    /// never connects without one).
    private func savedPassword(for slot: Slot, id: String) -> LiveSetupExit {
        let label = "\"" + slot.profileName + "\""
        for round in 0..<limits.checksPerSlot {
            switch check(slot: slot, id: id) {
            case .saved:
                return .done
            case .failed(let reason):
                return fail(reason)
            case .notSaved(let connect):
                guard round + 1 < limits.checksPerSlot else {
                    cancelOwned(connect, slot: slot, id: id)
                    return fail("the password for " + label + " is still not saved; turn Remember on when you type it.")
                }
                var request = "setup-live-fixtures: in Zeo VPN Bar, select " + label + " and type the password "
                    + slot.configuration.password + " with Remember on"
                if let answer = slot.configuration.challengeAnswer {
                    request += ", then the code " + answer + " when it is asked"
                }
                tools.tell(request + ". These are published fixture values, not secrets.")
                let deadline = promptDeadline ?? tools.now() + limits.promptMilliseconds
                promptDeadline = deadline
                switch waitForEntry(connect, slot: slot, id: id, until: deadline) {
                case .finished: continue
                case .timedOut:
                    tools.tell("setup-live-fixtures: the entry was not finished in time; run the setup again to resume.")
                    return .entryNotFinished
                case .failed(let reason): return fail(reason)
                }
            }
        }
        return .failed
    }

    /// The tool's notice when an attempt it started asks for input. Only the
    /// attempt a `zeovpn connect` started carries input requests on its
    /// stream, so this line on setup's own connect's error stream is evidence
    /// that the app accepted setup's connect and that its attempt asked for
    /// input. Pinned against the tool's wording in `AppControlTests`.
    public static func inputNotice(_ name: String) -> String {
        "zeovpn: " + name + " needs input in the app: open Zeo VPN Bar and select " + name + "."
    }

    private func check(slot: Slot, id: String) -> Check {
        let label = "\"" + slot.profileName + "\""
        // Never act on an attempt setup did not start: an active profile, or
        // one that owes cleanup, is refused before anything starts.
        switch state(of: id) {
        case "disconnected"?, "failed"?: break
        case let other?:
            return .failed(label + " is " + other + "; disconnect it in the app (or let its cleanup finish), then run the setup again.")
        case nil:
            return .failed("zeovpn status failed.")
        }
        let connect = tools.startZeovpn(["connect", "--", id])
        let notice = Self.inputNotice(slot.profileName)
        let deadline = tools.now() + limits.checkMilliseconds
        while true {
            if let exit = connect.exitStatus() {
                if exit == Self.connectRefused {
                    // The app refused the connect (another attempt started
                    // first); setup started nothing, so nothing is cancelled.
                    return .failed("the app refused setup's connect for " + label + "; nothing was cancelled.")
                }
                guard exit == 0 else {
                    // The tool ended without a final state of the attempt it
                    // may have started (a failure, or a lost stream): that
                    // attempt must be seen to end, never cancelled blind.
                    _ = settled(slot: slot, id: id)
                    return .failed("zeovpn connect ended with status \(exit) for " + label + "; nothing was cancelled.")
                }
                // Setup's own attempt connected with no input; slot B never should.
                guard disconnectConnected(slot: slot, id: id), settled(slot: slot, id: id) else {
                    return .failed(label + " could not be disconnected.")
                }
                return slot.configuration.challengeAnswer == nil ? .saved : .failed(label + " connected without its challenge.")
            }
            if connect.errorLines().contains(notice) {
                // Setup's attempt asked for input; while its connect runs the
                // profile's attempt is that one, since the app refuses a
                // second connect.
                let current = state(of: id)
                if connect.exitStatus() == nil {
                    switch current {
                    case "waitingForCredentials"?:
                        return .notSaved(connect)
                    case "waitingForChallenge"? where slot.configuration.challengeAnswer != nil:
                        return cancelOwned(connect, slot: slot, id: id) ? .saved : .failed(label + "'s attempt could not be cancelled.")
                    default:
                        break
                    }
                }
            }
            guard tools.now() < deadline else {
                if connect.errorLines().contains(notice) {
                    _ = cancelOwned(connect, slot: slot, id: id)
                } else {
                    // No evidence the app accepted this connect: stop only the
                    // tool, never cancel an attempt that may not be setup's.
                    if !connect.stop() { leftovers.append("a zeovpn connect for " + label + " did not exit.") }
                    leftovers.append("an attempt for " + label + " may still be running in the app; check it there.")
                }
                return .failed("checking " + label + " took too long.")
            }
            tools.pause(milliseconds: limits.pollMilliseconds)
        }
    }

    private enum Entry { case finished, timedOut, failed(String) }

    /// Waits until the person's attempt (setup's own) ends, however it ends;
    /// the check that follows decides. A connected attempt is disconnected
    /// first.
    private func waitForEntry(_ connect: any LiveBackgroundTool, slot: Slot, id: String, until deadline: Int64) -> Entry {
        while true {
            if let exit = connect.exitStatus() {
                if exit == 0, !disconnectConnected(slot: slot, id: id) {
                    return .failed("\"" + slot.profileName + "\" could not be disconnected.")
                }
                guard settled(slot: slot, id: id) else {
                    return .failed("setup's attempt for \"" + slot.profileName + "\" did not end in the app.")
                }
                return .finished
            }
            guard tools.now() < deadline else {
                cancelOwned(connect, slot: slot, id: id)
                return .timedOut
            }
            tools.pause(milliseconds: limits.pollMilliseconds)
        }
    }

    /// Cancels setup's own attempt, whose connect is still running, then
    /// waits a bounded time for that connect to end and reaps it. A connect
    /// that has already ended owns nothing, so nothing is cancelled.
    ///
    /// The app ends a cancelled attempt that never connected as failed with
    /// `userCancelled`, and `zeovpn disconnect` reports that failure with
    /// status 2. That status counts as a cancel only when a status read then
    /// shows exactly that ending; a connected attempt disconnects with 0.
    @discardableResult
    private func cancelOwned(_ connect: any LiveBackgroundTool, slot: Slot, id: String) -> Bool {
        let label = "\"" + slot.profileName + "\""
        // A connect that has ended may have lost its stream with the attempt
        // still active: confirm it ended, never cancel what may not be ours.
        guard connect.exitStatus() == nil else { return settled(slot: slot, id: id) }
        let disconnect = call(["disconnect", "--json", "--", id]).exit
        let notCancelled = "setup's attempt for " + label + " could not be cancelled; cancel it in the app."
        let deadline = tools.now() + limits.cleanupMilliseconds
        while connect.exitStatus() == nil && tools.now() < deadline {
            tools.pause(milliseconds: limits.pollMilliseconds)
        }
        if connect.exitStatus() == nil && !connect.stop() {
            if disconnect != 0 { leftovers.append(notCancelled) }
            leftovers.append("a zeovpn connect for " + label + " did not exit.")
            return false
        }
        let ended = settled(slot: slot, id: id)
        let cancelled: Bool
        switch disconnect {
        case 0: cancelled = true
        case Self.disconnectEndedFailed: cancelled = ended && endedAsCancelled(id)
        default: cancelled = false
        }
        if !cancelled { leftovers.append(notCancelled) }
        return ended && cancelled
    }

    /// `zeovpn connect`'s status when the app refused to start the attempt.
    static let connectRefused: Int32 = 5

    /// `zeovpn disconnect`'s status when the attempt it ended ended failed,
    /// which is how a cancelled attempt that never connected ends.
    static let disconnectEndedFailed: Int32 = 2

    /// Whether the profile now shows a cancelled attempt's ending: failed
    /// with `userCancelled`, owing no cleanup.
    private func endedAsCancelled(_ id: String) -> Bool {
        guard let profile = status(of: id) else { return false }
        return profile.state == "failed" && profile.failureCause == "userCancelled" && profile.cleanup == nil
    }

    /// Waits a bounded time for the profile to be inactive in the app
    /// (`disconnected` or `failed`, owing no cleanup) after setup's connect
    /// ended or was cancelled. If it is not, that is a leftover: the attempt
    /// is reported, never cancelled, since setup can no longer prove it is
    /// its own.
    private func settled(slot: Slot, id: String) -> Bool {
        let deadline = tools.now() + limits.cleanupMilliseconds
        var last: String?
        while true {
            last = state(of: id)
            if last == "disconnected" || last == "failed" { return true }
            guard tools.now() < deadline else { break }
            tools.pause(milliseconds: limits.pollMilliseconds)
        }
        leftovers.append("\"" + slot.profileName + "\" is still " + (last ?? "in an unknown state")
                         + " in the app after setup's connect ended; check it there.")
        return false
    }

    /// Disconnects setup's own attempt after its connect reported it
    /// connected.
    private func disconnectConnected(slot: Slot, id: String) -> Bool {
        guard call(["disconnect", "--json", "--", id]).exit == 0 else {
            leftovers.append("\"" + slot.profileName + "\" is still connected; disconnect it in the app.")
            return false
        }
        return true
    }

    private struct ListedProfile: Decodable {
        /// Present when cleanup is owed; its fields are not read.
        struct Cleanup: Decodable {}
        let id: String
        let state: String
        let failureCause: String?
        let cleanup: Cleanup?
    }

    private func status(of id: String) -> ListedProfile? {
        struct Listed: Decodable { let profiles: [ListedProfile] }
        let status = call(["status", "--json"])
        guard status.exit == 0, let listed = Self.decode(Listed.self, status.output) else { return nil }
        return listed.profiles.first { $0.id == id }
    }

    private func state(of id: String) -> String? { status(of: id)?.state }

    // MARK: Files

    public enum LockResult { case held(Int32), busy, refused }

    public static func takeLock(in directory: LiveStateDirectory, owner: uid_t) -> LockResult {
        let file = openat(directory.descriptor, lockName, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0o600)
        guard file >= 0 else { return .refused }
        var info = stat()
        guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == owner,
              info.st_mode & 0o077 == 0, info.st_nlink == 1 else {
            close(file)
            return .refused
        }
        guard flock(file, LOCK_EX | LOCK_NB) == 0 else {
            let busy = errno == EWOULDBLOCK
            close(file)
            return busy ? .busy : .refused
        }
        return .held(file)
    }

    /// Unlocks, then closes. `posix_spawn` copies every descriptor into the
    /// new child and closes the close-on-exec ones only when the new program
    /// loads, so a child spawned anywhere in this process holds the lock's
    /// open file description for that moment. Closing alone leaves the lock
    /// with that copy, and a setup right after this one is refused as if
    /// another were running. Unlocking acts on the description itself, so
    /// the lock is free whatever copies remain.
    public static func releaseLock(_ file: Int32) {
        flock(file, LOCK_UN)
        close(file)
    }

    /// The recorded IDs: a private regular file of at most 4 KiB holding one
    /// JSON object whose only keys are `profileA` and `profileB`, each a
    /// non-empty string of at most 256 bytes. No file means nothing recorded.
    public enum StateRead: Equatable {
        case read([String: String])
        case refused(String)
    }

    public static func readState(in directory: LiveStateDirectory, owner: uid_t) -> StateRead {
        let file = openat(directory.descriptor, stateName, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard file >= 0 else {
            return errno == ENOENT ? .read([:]) : .refused("the setup state file could not be opened.")
        }
        defer { close(file) }
        var info = stat()
        guard fstat(file, &info) == 0, info.st_mode & S_IFMT == S_IFREG, info.st_uid == owner,
              info.st_mode & 0o7777 == 0o600, info.st_nlink == 1, info.st_size <= maximumStateBytes else {
            return .refused("the setup state file is not a private regular file of at most 4 KiB.")
        }
        var bytes = [UInt8](repeating: 0, count: maximumStateBytes + 1)
        var total = 0
        while total < bytes.count {
            let count = bytes.withUnsafeMutableBytes { read(file, $0.baseAddress! + total, $0.count - total) }
            if count < 0 && errno == EINTR { continue }
            guard count >= 0 else { return .refused("the setup state file could not be read.") }
            if count == 0 { break }
            total += count
        }
        guard let parsed = parseState(Array(bytes.prefix(total))) else {
            return .refused("the setup state file is malformed. Remove it to start over.")
        }
        return .read(parsed)
    }

    public static func parseState(_ bytes: [UInt8]) -> [String: String]? {
        guard bytes.count <= maximumStateBytes, LiveXMLBody.isValidUTF8(bytes),
              let pairs = FlatStringObject.parse(bytes) else { return nil }
        var out: [String: String] = [:]
        for (key, value) in pairs {
            guard slots.contains(where: { $0.stateKey == key }), out[key] == nil,
                  !value.isEmpty, value.utf8.count <= 256 else { return nil }
            out[key] = value
        }
        return out
    }

    /// Temporary file, fsync, then rename over the old state.
    public static func writeState(_ state: [String: String], in directory: LiveStateDirectory) -> Bool {
        guard let data = try? JSONSerialization.data(withJSONObject: state, options: [.sortedKeys]),
              data.count <= maximumStateBytes else { return false }
        let temporary = ".\(stateName).\(LiveLoginExchange.randomToken()).tmp"
        let file = openat(directory.descriptor, temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard file >= 0 else { return false }
        var failed = fchmod(file, 0o600) != 0
        var written = 0
        let bytes = Array(data)
        while !failed && written < bytes.count {
            let count = bytes[written...].withUnsafeBytes { write(file, $0.baseAddress, $0.count) }
            if count < 0 && errno == EINTR { continue }
            if count <= 0 { failed = true } else { written += count }
        }
        if !failed && fsync(file) != 0 { failed = true }
        close(file)
        if failed || renameat(directory.descriptor, temporary, directory.descriptor, stateName) != 0 {
            unlinkat(directory.descriptor, temporary, 0)
            return false
        }
        _ = fsync(directory.descriptor)
        return true
    }

    static func decode<Value: Decodable>(_ type: Value.Type, _ text: String) -> Value? {
        try? JSONDecoder().decode(type, from: Data(text.utf8))
    }

    public static func loopbackHost() -> String {
        var buffer = [CChar](repeating: 0, count: 32)
        _ = live_gateway_loopback_host(&buffer, buffer.count)
        return buffer.withUnsafeBufferPointer { String(cString: $0.baseAddress!) }
    }
}

/// A strict parser for one JSON object whose values are all strings, with
/// keys compared after decoding, so a duplicate written with escapes is still
/// a duplicate. (The package cannot use the app's strict scanner: the app's
/// package already depends on this one.) Each string token is found
/// structurally and decoded by `JSONSerialization` on its own.
enum FlatStringObject {
    static func parse(_ bytes: [UInt8]) -> [(String, String)]? {
        var index = 0
        func skipSpace() {
            while index < bytes.count, [0x20, 0x09, 0x0A, 0x0D].contains(bytes[index]) { index += 1 }
        }
        func expect(_ byte: UInt8) -> Bool {
            skipSpace()
            guard index < bytes.count, bytes[index] == byte else { return false }
            index += 1
            return true
        }
        func string() -> String? {
            skipSpace()
            guard index < bytes.count, bytes[index] == UInt8(ascii: "\"") else { return nil }
            let start = index
            index += 1
            while index < bytes.count {
                let byte = bytes[index]
                if byte < 0x20 { return nil }
                if byte == UInt8(ascii: "\\") {
                    index += 2
                    continue
                }
                index += 1
                if byte == UInt8(ascii: "\"") {
                    let token = Data(bytes[start..<index])
                    return (try? JSONSerialization.jsonObject(with: token, options: .fragmentsAllowed)) as? String
                }
            }
            return nil
        }
        guard expect(UInt8(ascii: "{")) else { return nil }
        var pairs: [(String, String)] = []
        var keys = Set<String>()
        if expect(UInt8(ascii: "}")) {
            skipSpace()
            return index == bytes.count ? pairs : nil
        }
        while true {
            guard let key = string(), keys.insert(key).inserted, expect(UInt8(ascii: ":")), let value = string() else { return nil }
            pairs.append((key, value))
            if expect(UInt8(ascii: ",")) { continue }
            guard expect(UInt8(ascii: "}")) else { return nil }
            break
        }
        skipSpace()
        return index == bytes.count ? pairs : nil
    }
}
