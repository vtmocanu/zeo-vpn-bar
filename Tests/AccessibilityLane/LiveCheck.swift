#if DEBUG
import AppKit
import ApplicationServices
import Foundation

/// The arguments of the live check.
struct LiveArguments: Equatable {
    var app = URL(fileURLWithPath: "/Applications/ZeoVPNBar.app")
    var fixtureState = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Application Support/ZeoVPNBar Fixture Gateways")
    var evidence: URL?
    var stopGateways: URL?
    var startGateways: URL?
    /// The keys the running fixture gateways reported, for slots A and B.
    var pins: [String] = []

    /// Nil for anything but known options, each once, with absolute paths,
    /// and without both pins.
    init?(_ arguments: [String]) {
        guard arguments.count.isMultiple(of: 2) else { return nil }
        var seen: Set<String> = []
        var given: [String: String] = [:]
        for index in stride(from: 0, to: arguments.count, by: 2) {
            let option = arguments[index], path = arguments[index + 1]
            guard seen.insert(option).inserted else { return nil }
            if ["--pin-a", "--pin-b"].contains(option) {
                guard path.hasPrefix("pin-sha256:") else { return nil }
                given[option] = path
                continue
            }
            guard path.hasPrefix("/") else { return nil }
            let url = URL(fileURLWithPath: path)
            switch option {
            case "--app": app = url
            case "--fixture-state": fixtureState = url
            case "--evidence": evidence = url
            case "--stop-gateways": stopGateways = url
            case "--start-gateways": startGateways = url
            default: return nil
            }
        }
        guard (stopGateways == nil) == (startGateways == nil), let a = given["--pin-a"], let b = given["--pin-b"] else { return nil }
        pins = [a, b]
    }
}

enum LiveCheck {
    /// Steps, clean-up, the last look, then the hard stop, all within three minutes.
    static let stepSeconds = 125.0
    static let cleanUpSeconds = 47.0
    static let cleanUpSecondsEach = 15.0
    static let lastLookSeconds = 6.0
    static let hardStopSeconds = 180.0

    /// Tests both permissions without asking macOS to show a prompt.
    static func permissions() -> LiveExit {
        let accessibility = AXIsProcessTrusted(), recording = CGPreflightScreenCaptureAccess()
        axReport("permission-accessibility", accessibility ? "pass" : "blocked", accessibility ? "granted" : "not-granted")
        axReport("permission-screen-recording", recording ? "pass" : "blocked", recording ? "granted" : "not-granted-screenshots-only")
        if !accessibility { return .accessibilityMissing }
        return recording ? .passed : .screenRecordingMissing
    }

    /// One line about the installed app, for the script around a run: which
    /// process it is and when it started, whether its popover is open, and its
    /// main window. Reads only. Nothing is printed unless all of it was read.
    static func state(of app: URL) -> LiveExit {
        guard AXIsProcessTrusted() else { return .accessibilityMissing }
        do {
            let target = try LiveTarget.installed(app)
            guard target.servesItsSocket, let launched = NSRunningApplication(processIdentifier: target.pid)?.launchDate else { return .notReady }
            let c = LiveContext(target, evidence: nil, clock: newClock(), cleanUp: LiveCleanUp())
            var value: CFTypeRef?
            // An app without a window says so with an empty list.
            guard AXUIElementCopyAttributeValue(c.app, kAXWindowsAttribute as CFString, &value) == .success, let windows = value as? [AXUIElement] else { return .notReady }
            // Both answers come from this one list.
            var window = "closed", menu = "closed"
            for element in windows {
                guard try c.identity(element, kAXTitleAttribute) == LiveContext.windowTitle else {
                    if try c.identity(element, kAXRoleAttribute) != kAXSheetRole { menu = "open" }
                    continue
                }
                guard window == "closed", let isMinimized = c.value(element, kAXMinimizedAttribute) as? Bool else { return .notReady }
                window = isMinimized ? "minimized" : "open"
            }
            // Still the same process, and still the one that answers.
            guard try LiveTarget.installed(app).pid == target.pid, target.servesItsSocket,
                  NSRunningApplication(processIdentifier: target.pid)?.launchDate == launched else { return .notReady }
            print("app \(target.pid)-\(Int(launched.timeIntervalSince1970 * 1000)) menu \(menu) window \(window)")
            return .passed
        } catch { return .notReady }
    }

    /// The end state the session relies on: both fixtures at rest, everything else as it was.
    static func isClean(before: LiveStatus, after: LiveStatus, fixtures: Set<String>) -> Bool {
        func others(_ status: LiveStatus) -> [LiveStatus.Profile] { status.profiles.filter { !fixtures.contains($0.id) } }
        let mine = after.profiles.filter { fixtures.contains($0.id) }
        return mine.count == fixtures.count && mine.allSatisfy(\.isAtRest) && others(before) == others(after)
    }

    /// What else the hard stop must end; only the rehearsal sets it.
    nonisolated(unsafe) static var atHardStop: () -> Void = {}
    nonisolated(unsafe) private static var armed = false

    /// Made together with the hard stop, so both count from the same moment.
    static func newClock() -> LiveClock {
        armHardStop()
        return LiveClock(runSeconds: stepSeconds, cleanUpSeconds: cleanUpSeconds, idle: {
            // Of any kind: keys, clicks and pointer moves.
            CGEventType(rawValue: ~0).map { CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: $0) } ?? .nan
        })
    }

    /// The one limit nothing can hold up. Only the first call counts.
    static func armHardStop() {
        guard !armed else { return }
        armed = true
        // Should the orderly stop below hang.
        DispatchQueue.global(qos: .userInteractive).asyncAfter(deadline: .now() + hardStopSeconds + 1) { _exit(LiveExit.notClean.rawValue) }
        DispatchQueue.global().asyncAfter(deadline: .now() + hardStopSeconds) {
            atHardStop()
            // A reader that has stalled must not hold up the end.
            DispatchQueue.global().async { axReport("live-check", "fail", "hard-time-limit") }
            Thread.sleep(forTimeInterval: 0.5)
            _exit(LiveExit.notClean.rawValue)
        }
    }

    static func run(_ arguments: LiveArguments) -> LiveExit {
        let target: LiveTarget
        do { target = try LiveTarget.installed(arguments.app) } catch {
            axReport("ready", "fail", "one-running-app-at-that-path-required")
            return .notReady
        }
        var control: LiveGateways.Control?
        if let stop = arguments.stopGateways, let start = arguments.startGateways {
            control = .init(stop: { try $0.tool(stop, reading: false, seconds: 10)?.exit == 0 }, start: { try $0.tool(start, reading: false, seconds: 10)?.exit == 0 })
        }
        return run(target, fixtureState: arguments.fixtureState, pins: arguments.pins, evidence: arguments.evidence,
                   gateways: LiveGateways(answer: LiveGateways.listening, control: control))
    }

    static func run(_ target: LiveTarget, fixtureState: URL, pins: [String], evidence: URL?, gateways: LiveGateways,
                    clock: LiveClock = newClock()) -> LiveExit {
        guard AXIsProcessTrusted() else {
            axReport("permission-accessibility", "blocked", "not-granted")
            return .accessibilityMissing
        }
        watchLiveSignals()
        let cleanUp = LiveCleanUp()
        let c: LiveContext, before: LiveStatus, fixtures: LiveFixtureProfiles, windowWasOpen: Bool
        do {
            if let evidence, !isPrivateFolder(evidence) { throw LiveStop.failed("evidence-folder-not-private") }
            c = LiveContext(target, evidence: evidence, clock: clock, cleanUp: cleanUp)
            guard target.servesItsSocket else { throw LiveStop.failed("another-app-answers-zeovpn") }
            before = try c.status()
            guard before.app.helper == "ready", before.app.store == "ready" else { throw LiveStop.failed("helper-or-store-not-ready") }
            fixtures = try fixtureProfiles(fixtureState, in: before)
            for (index, profile) in [fixtures.a, fixtures.b].enumerated() {
                let settings = try c.answer(LiveFixtureProfiles.Settings.self, ["profile", "show", "--json", profile.id], "fixture-settings-unavailable")
                guard settings.isFixture(profile, port: LiveFixtureProfiles.ports[index], pin: pins[index]) else { throw LiveStop.failed("fixture-profile-changed") }
                guard LiveFixtureProfiles.hasNoAutomaticAction(profile.id, store: target.store) else { throw LiveStop.failed("fixture-reconnects-automatically") }
            }
            guard gateways.bothAnswer else { throw LiveStop.failed("fixture-gateways-do-not-answer") }
            guard try c.editor() == nil else { throw LiveStop.failed("an-editor-is-open") }
            windowWasOpen = try c.mainWindow() != nil
            // Right after an install the icon can take a while to appear.
            let popover = PopoverDriver(c: c)
            guard try !popover.hasOtherWindow() else { throw LiveStop.failed("another-window-is-open") }
            do { _ = try clock.wait(15, "icon-not-visible") { try popover.iconIsVisible() ? true : nil } } catch {
                popover.noteIconPlace()
                throw error
            }
        } catch {
            if case LiveStop.failed(let reason) = error { axReport("ready", "fail", "\(reason)") } else { axReport("ready", "fail", "app-did-not-answer") }
            return .notReady
        }
        if !windowWasOpen {
            cleanUp.add("main-window-close") {
                // Never under an editor or a dialog that could not be closed.
                guard cleanUp.owed == 1, try c.editor() == nil else { throw LiveStop.failed("earlier-clean-up-owed") }
                try c.closeMainWindow()
            }
        }

        // However the steps end, no popover stays open.
        cleanUp.add("popover-left-open") { try PopoverDriver(c: c).leaveClosed() }

        let report: LiveRunner.Report = { axReport("\($0)", $1, $2) }
        let result = LiveRunner.run(popoverSteps(c, fixtures: fixtures, gateways: gateways) + editorSteps(c), clock: clock,
                                    cleanUp: cleanUp, secondsEach: cleanUpSecondsEach, notPassed: c.saveTree, report: report)

        let undone = cleanUp.runAll(clock: clock, secondsEach: cleanUpSecondsEach, report: report)
        clock.begin(last: lastLookSeconds)
        let after = try? c.status()
        let answered = gateways.bothAnswer
        // What was read too late is not known to be so.
        let inTime = (try? clock.check()) != nil
        let clean = undone && answered && inTime && after.map { isClean(before: before, after: $0, fixtures: [fixtures.a.id, fixtures.b.id]) } == true
        axReport("state-after", clean ? "pass" : "fail", clean ? "fixtures-at-rest-others-unchanged" : "not-clean")
        // The last look: input after the last step counts too.
        let disturbed = clock.noticeOthers()
        if disturbed { axReport("nobody-else-uses-the-mac", "blocked", "other-input-this-run-does-not-count") }
        return result.ending(clean: clean, disturbed: disturbed)
    }

    /// The profiles the fixture setup recorded, by ID and by name, both at rest.
    static func fixtureProfiles(_ directory: URL, in status: LiveStatus) throws -> LiveFixtureProfiles {
        guard let data = try? Data(contentsOf: directory.appendingPathComponent("setup-state.json")), data.count <= 4096,
              let ids = try? JSONDecoder().decode([String: String].self, from: data) else { throw LiveStop.failed("fixture-setup-missing") }
        func profile(_ key: String, _ name: String) throws -> LiveStatus.Profile {
            let named = status.profiles.filter { $0.name == name }
            guard named.count == 1, let profile = named.first, profile.id == ids[key] else { throw LiveStop.failed("fixture-profile-missing") }
            guard profile.isAtRest else { throw LiveStop.failed("fixture-profile-busy") }
            return profile
        }
        return LiveFixtureProfiles(a: try profile("profileA", "Fixture Gateway A"), b: try profile("profileB", "Fixture Gateway B"))
    }

    static func isPrivateFolder(_ url: URL) -> Bool {
        var info = stat()
        return lstat(url.path, &info) == 0 && info.st_mode & S_IFMT == S_IFDIR && info.st_uid == getuid() && info.st_mode & 0o077 == 0
    }
}
#endif
